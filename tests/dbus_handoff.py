#!/usr/bin/env python3
"""Run with dbus-run-session in a Linux environment that has dbus-python and GLib."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import dbus


NAME = "org.freedesktop.Notifications"
OLD_OWNER = """
import dbus, dbus.mainloop.glib, dbus.service
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
name = dbus.service.BusName("org.freedesktop.Notifications", bus=bus, do_not_queue=True)
GLib.MainLoop().run()
"""


@contextmanager
def start(args, env, log):
    with log.open("wb") as output:
        process = subprocess.Popen(args, env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def wait_until(check, detail):
    deadline = time.monotonic() + 7
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except dbus.DBusException as error:
            if error.get_dbus_name() != "org.freedesktop.DBus.Error.NameHasNoOwner":
                raise
        time.sleep(0.05)
    raise AssertionError(detail())


def check(entrypoint, root):
    live = dbus.SessionBus()
    names = dbus.Interface(live.get_object("org.freedesktop.DBus", "/org/freedesktop/DBus"),
                           "org.freedesktop.DBus")

    def owner_pids():
        return [int(names.GetConnectionUnixProcessID(owner)) for owner in names.ListQueuedOwners(NAME)]

    config = root / "config.json"
    spool = root / "spool.db"
    legacy = root / "unsent.jsonl"
    env = {**os.environ, "FORWARDER_CONFIG": str(config), "FORWARDER_SPOOL": str(spool),
           "FORWARDER_CACHE": str(legacy)}
    config.write_text('{"enabled":false}')
    next_log = root / "next.log"

    with start([sys.executable, "-c", OLD_OWNER], env, root / "old.log") as old:
        wait_until(lambda: owner_pids() == [old.pid], lambda: "test's old owner did not register")
        with start([sys.executable, entrypoint, "--wait-for-name"], env, next_log) as new:
            wait_until(lambda: owner_pids() == [old.pid, new.pid], next_log.read_text)
            # A legacy failure that arrives while the new receiver is queued must
            # still be imported on acquisition.
            legacy.write_text('{"title":"legacy","content":"before handoff","actions":[]}\n')
            old.terminate()
            old.wait(timeout=2)
            wait_until(lambda: owner_pids() == [new.pid] and "Listening on" in next_log.read_text(),
                       next_log.read_text)
            service = dbus.Interface(live.get_object(NAME, "/org/freedesktop/Notifications"), NAME)
            service.Notify("handoff-test", dbus.UInt32(0), "", "new", "after handoff",
                           dbus.Array([], signature="s"), dbus.Dictionary({}, signature="sv"),
                           dbus.Int32(1000), timeout=3)
            with closing(sqlite3.connect(spool)) as connection:
                rows = list(connection.execute("SELECT delivery_id, payload FROM outbox ORDER BY id"))
            assert len(rows) == 2 and rows[0][0] != rows[1][0], rows
            assert [json.loads(payload)["content"] for _, payload in rows] == ["before handoff", "after handoff"]

    deliveries = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            deliveries.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            config.write_text(json.dumps({"webhook_url": f"http://127.0.0.1:{server.server_port}/webhook",
                                          "secret_type": "bearer", "secret": "isolated-handoff-test"}))
            with start([sys.executable, entrypoint], env, next_log) as restarted:
                wait_until(lambda: owner_pids() == [restarted.pid] and len(deliveries) == 2, next_log.read_text)
                assert [row["delivery_id"] for row in deliveries] == [entry[0] for entry in rows]

                def empty():
                    with closing(sqlite3.connect(spool)) as connection:
                        return connection.execute("SELECT count(*) FROM outbox").fetchone() == (0,)

                wait_until(empty, next_log.read_text)
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="aumn-hub-handoff.") as directory:
        check(Path(sys.argv[1]), Path(directory))
    print("Private D-Bus handoff and durable FIFO replay passed")
