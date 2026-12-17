#!/usr/bin/env python3
import argparse
import fcntl
import http.client
import json
import logging
import os
import random
import signal
import sqlite3
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

CONFIG_PATH = Path(os.environ.get("FORWARDER_CONFIG", "/config/config.json"))
SPOOL_PATH = Path(os.environ.get("FORWARDER_SPOOL", "/config/spool.db"))
LEGACY_PATH = Path(os.environ.get("FORWARDER_CACHE", "/config/unsent_cache.jsonl"))

# momora mounts the entrypoint by itself at /app/notify_forwarder.py.
if not Path(__file__).with_name("spool.py").is_file():
    sys.path.insert(0, str(CONFIG_PATH.parent.resolve()))

from spool import Spool, now_ms


LOG = logging.getLogger("momora-forwarder")
IDLE_PROBE_SECONDS = 30
MAX_RESPONSE_BYTES = 64 * 1024
NOTIFICATIONS = "org.freedesktop.Notifications"
DINGTALK_PATH = "/webhooks/dingtalk"


@dataclass(frozen=True)
class Target:
    url: str
    headers: dict


def config(path):
    with path.open(encoding="utf-8") as file:
        settings = json.load(file)
    if not isinstance(settings, dict):
        raise ValueError("Expected a config object")
    return settings


def target(path):
    settings = config(path)
    if not settings.get("enabled", True):
        return None
    url = settings.get("webhook_url", "").strip()
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" and
            not (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"))):
        raise ValueError("Set an HTTPS webhook URL")
    if (not parsed.hostname or parsed.port == 0 or parsed.username is not None
            or parsed.password is not None or parsed.fragment):
        raise ValueError("Invalid webhook URL")
    if settings.get("method", "POST").upper() != "POST" or settings.get("json_template"):
        raise ValueError("The forwarder requires POST and the full structured payload")
    if settings.get("secret_type") != "bearer":
        raise ValueError("Set secret_type to bearer")
    secret = settings.get("secret", "").strip()
    if not secret or any(not 33 <= ord(char) <= 126 for char in secret):
        raise ValueError("Set a valid Bearer secret")
    headers = {
        key: value for key, value in settings.get("headers", {}).items()
        if key.lower() not in ("authorization", "content-length", "content-type", "host", "transfer-encoding")
    }
    if not all(isinstance(value, str) and "\r" not in value and "\n" not in value for value in headers.values()):
        raise ValueError("Invalid headers")
    headers.update({"Content-Type": "application/json; charset=utf-8", "Authorization": f"Bearer {secret}"})
    return Target(url, headers)


def valid_receipt(body):
    try:
        receipt = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        return False
    return (isinstance(receipt, dict) and receipt.get("ok") is True
            and type(receipt.get("id")) is int and 0 < receipt["id"] < 2**63
            and type(receipt.get("duplicate")) is bool)


class Transport:
    def __init__(self):
        self.connection = None
        self.origin = None
        self.last_used = 0

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        self.origin = None

    def post(self, destination, payload):
        url = urllib.parse.urlsplit(destination.url)
        path = urllib.parse.urlunsplit(("", "", url.path or "/", url.query, ""))
        return self.request(url, "POST", path, payload.encode("utf-8"), destination.headers, timeout=10)

    def warm(self, destination):
        url = urllib.parse.urlsplit(destination.url)
        if url.path != DINGTALK_PATH:
            return
        if (self.origin == self.address(url) and self.connection.sock is not None
                and time.monotonic() - self.last_used < IDLE_PROBE_SECONDS):
            return
        if self.request(url, "GET", "/healthz", None, {}, timeout=1) != 200:
            self.close()

    @staticmethod
    def address(url):
        return url.scheme, url.hostname, url.port or (443 if url.scheme == "https" else 80)

    def request(self, url, method, path, body, headers, *, timeout):
        origin = self.address(url)
        if self.origin != origin:
            self.close()
        reusable = self.connection is not None and self.connection.sock is not None
        for _ in range(2 if reusable else 1):
            if self.connection is None:
                cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
                self.connection = cls(origin[1], origin[2], timeout=timeout)
                self.origin = origin
            connection = self.connection
            try:
                connection.timeout = timeout
                if connection.sock is not None:
                    connection.sock.settimeout(timeout)
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
            except ConnectionError:
                # The peer can close an idle socket between requests. Reuse the
                # same delivery payload on a fresh connection in that case.
                self.close()
                continue
            except (OSError, http.client.HTTPException, ValueError):
                self.close()
                return None
            with response:
                status = response.status
                require_receipt = method == "POST" and url.path == DINGTALK_PATH and status == 200
                try:
                    data = response.read(MAX_RESPONSE_BYTES + 1)
                except (OSError, http.client.HTTPException):
                    self.close()
                    if require_receipt:
                        return None
                else:
                    if response.will_close or not response.isclosed():
                        self.close()
                    # Bounded HTTPResponse.read can return a short body without
                    # raising IncompleteRead. Don't dequeue an uncertain delivery.
                    if require_receipt and (response.length or len(data) > MAX_RESPONSE_BYTES
                                            or not valid_receipt(data)):
                        LOG.warning("Invalid or incomplete Hub receipt. Delivery remains queued.")
                        return None
                self.last_used = time.monotonic()
                return status
        return None


def post(destination, payload):
    transport = Transport()
    try:
        return transport.post(destination, payload)
    finally:
        transport.close()


def retry_delay(failures, status):
    if status in (401, 403):
        return 60_000
    ceiling = min(300_000, 1000 * (2 ** min(failures, 9)))
    return random.randint(ceiling // 2, ceiling)


class Sender:
    def __init__(self, spool, config_path, *, clock=now_ms, send=None):
        self.spool = spool
        self.config_path = config_path
        self.clock = clock
        self.transport = Transport() if send is None else None
        self.send = self.transport.post if send is None else send
        self.next_idle_probe = 0
        self.config_warning = False

    def close(self):
        if self.transport is not None:
            self.transport.close()

    def load_target(self):
        try:
            destination = target(self.config_path)
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError):
            if not self.config_warning:
                LOG.warning("Webhook configuration unavailable. Deliveries remain in the queue.")
                self.config_warning = True
            return None
        self.config_warning = False
        return destination

    def step(self):
        row = self.spool.next()
        if row is None:
            now = time.monotonic()
            if self.transport is not None and now >= self.next_idle_probe:
                self.next_idle_probe = now + IDLE_PROBE_SECONDS
                destination = self.load_target()
                if destination is None:
                    self.transport.close()
                else:
                    self.transport.warm(destination)
            return 1
        waiting = row["retry_at_ms"] - self.clock()
        if waiting > 0:
            return waiting / 1000
        destination = self.load_target()
        if destination is None:
            self.close()
            return 1
        status = self.send(destination, row["payload"])
        now = self.clock()
        if status == 200:
            self.spool.delivered(row)
            LOG.info("Delivered row=%s status=200", row["id"])
            return 0
        if status in (400, 413, 422):
            self.spool.reject(row, status, now)
            LOG.warning("Moved row=%s to dead letter status=%s", row["id"], status)
            return 0
        delay = retry_delay(row["failures"], status)
        self.spool.retry(row, status, now + delay)
        LOG.warning("Will retry row=%s status=%s delay_ms=%s", row["id"], status, delay)
        return delay / 1000


def sender_loop(wake, stopped):
    with Spool(SPOOL_PATH) as spool:
        sender = Sender(spool, CONFIG_PATH)
        try:
            while not stopped.is_set():
                wake.clear()
                try:
                    delay = sender.step()
                except sqlite3.Error:
                    LOG.error("Could not update the SQLite spool. Pending deliveries are retained.")
                    delay = 1
                wake.wait(min(delay, 1))
        finally:
            sender.close()


def dbus_value(dbus, value):
    if isinstance(value, dbus.Boolean):
        return bool(value)
    if isinstance(value, dbus.ByteArray):
        return f"<bytes:{len(value)}>"
    if isinstance(value, dbus.Array) and len(value) > 64 and isinstance(value[0], dbus.Byte):
        return f"<byte-array:{len(value)}>"
    if isinstance(value, (list, tuple)):
        return [dbus_value(dbus, item) for item in value]
    if isinstance(value, dict):
        return {
            str(key): "<omitted-image-bytes>" if str(key) in ("image-data", "image_data", "icon_data")
            else dbus_value(dbus, item)
            for key, item in value.items()
        }
    if isinstance(value, str):
        return str(value)
    if isinstance(value, (int, float)):
        return value
    return str(value)


def notification_daemon(dbus, connection, spool, wake, ignore_empty):
    interface = NOTIFICATIONS

    class Notifications(dbus.service.Object):
        def __init__(self):
            super().__init__(connection, "/org/freedesktop/Notifications")
            self.next_id = 1

        @dbus.service.method(interface, in_signature="", out_signature="as")
        def GetCapabilities(self):
            return ["body", "body-markup", "actions", "icon-static", "persistence"]

        @dbus.service.method(interface, in_signature="susssasa{sv}i", out_signature="u")
        def Notify(self, app_name, replaces_id, app_icon, summary, body, actions, hints, expire_timeout):
            nid = int(replaces_id) or self.next_id
            if not replaces_id:
                self.next_id = (self.next_id % (2 ** 32 - 1)) + 1
            summary, body = str(summary), str(body)
            if not (ignore_empty and not (summary.strip() or body.strip())):
                spool.enqueue({
                    "notification_id": nid,
                    "replaces_id": int(replaces_id),
                    "app": str(app_name),
                    "app_icon": str(app_icon),
                    "title": summary,
                    "content": body,
                    "actions": dbus_value(dbus, actions),
                    "hints": dbus_value(dbus, hints),
                    "expire_timeout": int(expire_timeout),
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "timestamp_ms": now_ms(),
                })
                wake.set()
            return dbus.UInt32(nid)

        @dbus.service.method(interface, in_signature="u", out_signature="")
        def CloseNotification(self, nid):
            self.NotificationClosed(dbus.UInt32(nid), dbus.UInt32(3))

        @dbus.service.method(interface, in_signature="", out_signature="ssss")
        def GetServerInformation(self):
            return ("dingtalk-webhook-forwarder", "momora", "2.0", "1.2")

        @dbus.service.signal(interface, signature="uu")
        def NotificationClosed(self, nid, reason):
            pass

        @dbus.service.signal(interface, signature="us")
        def ActionInvoked(self, nid, action_key):
            pass

    return Notifications()


def run_notifications(spool, wait_for_name):
    import dbus
    import dbus.bus
    import dbus.mainloop.glib
    import dbus.service
    from gi.repository import GLib

    try:
        ignore_empty = config(CONFIG_PATH).get("ignore_empty_body", False) is True
    except (OSError, UnicodeError, ValueError):
        ignore_empty = False

    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    loop = GLib.MainLoop()
    wake, stopped = threading.Event(), threading.Event()
    daemon = notification_daemon(dbus, bus, spool, wake, ignore_empty)
    worker = threading.Thread(target=sender_loop, args=(wake, stopped), name="webhook-outbox", daemon=True)
    startup_error = None

    def acquired(_name):
        nonlocal startup_error
        if worker.ident is not None:
            return
        try:
            pending, invalid = spool.import_legacy(LEGACY_PATH)
        except (OSError, sqlite3.Error) as error:
            startup_error = error
            loop.quit()
            return
        if pending or invalid:
            LOG.info("Legacy spool import queued=%s dead_letter=%s", pending, invalid)
        worker.start()
        LOG.info("Listening on %s", NOTIFICATIONS)

    def quit_loop():
        loop.quit()
        return False

    bus.add_signal_receiver(
        acquired, signal_name="NameAcquired", dbus_interface="org.freedesktop.DBus",
        bus_name="org.freedesktop.DBus", path="/org/freedesktop/DBus", arg0=NOTIFICATIONS,
    )
    flags = 0 if wait_for_name else dbus.bus.NAME_FLAG_DO_NOT_QUEUE
    result = bus.request_name(NOTIFICATIONS, flags)
    if result == dbus.bus.REQUEST_NAME_REPLY_PRIMARY_OWNER:
        acquired(NOTIFICATIONS)
    elif wait_for_name and result == dbus.bus.REQUEST_NAME_REPLY_IN_QUEUE:
        LOG.info("Waiting for ownership of %s", NOTIFICATIONS)
    else:
        raise RuntimeError(f"Could not acquire {NOTIFICATIONS}")

    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, quit_loop)
        if startup_error is None:
            loop.run()
        if startup_error is not None:
            raise startup_error
    finally:
        stopped.set()
        wake.set()
        if worker.ident is not None:
            worker.join(timeout=12)
        daemon.remove_from_connection()


def main():
    parser = argparse.ArgumentParser(description="Persist and forward DingTalk notifications")
    parser.add_argument("--wait-for-name", action="store_true", help="Queue for the D-Bus name during a process handoff")
    args = parser.parse_args()
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    SPOOL_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with Path(f"{SPOOL_PATH}.lockfile").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with Spool(SPOOL_PATH) as spool:
            run_notifications(spool, args.wait_for_name)


if __name__ == "__main__":
    main()
