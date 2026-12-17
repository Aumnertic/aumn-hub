import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from notify_forwarder import MAX_RESPONSE_BYTES, Sender, notification_daemon, post, target
from spool import Spool


class ForwarderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "spool.db"
        self.settings = self.root / "config.json"
        self.write_config("http://127.0.0.1:18080/webhooks/dingtalk")

    def write_config(self, url, **fields):
        self.settings.write_text(json.dumps({
            "webhook_url": url, "secret_type": "bearer", "secret": "fixture-key", **fields,
        }), encoding="utf-8")

    def test_fifo_retry_restart_and_dead_letter(self):
        now = 10_000
        expected = [500, 401, 400, 422, 413, 200, 200]
        seen = []

        def transport(destination, payload):
            value = json.loads(payload)
            seen.append((destination.url, value["delivery_id"]))
            return expected.pop(0)

        with Spool(self.database) as queue:
            entries = [queue.enqueue({"content": str(n)}) for n in range(5)]
            attempt = Sender(queue, self.settings, clock=lambda: now, send=transport)
            self.assertTrue(0.5 <= attempt.step() <= 1)
            self.assertEqual(queue.next()["failures"], 1)
            persisted = queue.next()["retry_at_ms"]

        with Spool(self.database) as queue:
            attempt = Sender(queue, self.settings, clock=lambda: now, send=transport)
            self.assertGreater(attempt.step(), 0)
            self.assertEqual(len(seen), 1)
            now = persisted
            self.assertEqual(attempt.step(), 60)
            self.assertEqual(queue.next()["last_status"], 401)
            self.assertEqual(queue.next()["retry_at_ms"], now + 60_000)
            self.assertEqual(queue.next()["delivery_id"], entries[0])
            self.write_config("http://127.0.0.1:18080/new")
            now += 60_000
            for _ in range(5):
                self.assertEqual(attempt.step(), 0)
            self.assertIsNone(queue.next())
            dead = queue.db.execute("SELECT delivery_id, status FROM dead_letter ORDER BY outbox_id").fetchall()
            self.assertEqual([tuple(row) for row in dead], list(zip(entries[:3], [400, 422, 413])))

        self.assertEqual([delivery for _, delivery in seen], [entries[0], entries[0], *entries])
        self.assertTrue(seen[2][0].endswith("/new"))
        self.assertFalse(expected)

    def test_legacy_import_survives_crash_and_keeps_malformed_lines(self):
        legacy = self.root / "unsent_cache.jsonl"
        original = b'{"title":"first","content":"queued","actions":[]}\n{broken\n'
        legacy.write_bytes(original)
        with Spool(self.database) as queue:
            self.assertEqual(queue.import_legacy(legacy), (1, 1))
            first = queue.next()
            self.assertEqual(json.loads(first["payload"])["text"], "[first] queued")
            self.assertEqual(json.loads(first["payload"])["delivery_id"], first["delivery_id"])
            self.assertEqual(queue.db.execute("SELECT payload FROM dead_letter").fetchone()[0], b"{broken")
            queue.delivered(first)
        with Spool(self.database) as queue:
            self.assertEqual(queue.import_legacy(legacy), (0, 0))
            self.assertIsNone(queue.next())
            self.assertEqual(legacy.read_bytes(), original)
            legacy.write_bytes(original + b'{"title":"second","content":"also queued"}\n')
            self.assertEqual(queue.import_legacy(legacy), (1, 0))
            self.assertNotEqual(queue.next()["delivery_id"], first["delivery_id"])

    def test_dbus_callback_commits_before_returning(self):
        def decorator(*_args, **_kwargs):
            return lambda function: function

        class Object:
            def __init__(self, bus, path):
                pass

        class DummyType:
            pass

        dbus = SimpleNamespace(
            service=SimpleNamespace(Object=Object, method=decorator, signal=decorator),
            UInt32=int, Boolean=DummyType, ByteArray=DummyType, Array=DummyType, Byte=DummyType,
        )
        wake = threading.Event()
        with Spool(self.database) as spool, closing(sqlite3.connect(self.database)) as observer:
            daemon = notification_daemon(dbus, None, spool, wake, False)
            returned_id = daemon.Notify("钉钉", 0, "", "赛事群", "同学: 报名", ["open"], {"image-data": [1, 2]}, 3000)
            self.assertEqual(returned_id, 1)
            self.assertTrue(wake.is_set())
            stored = observer.execute("SELECT payload FROM outbox").fetchone()[0]
            self.assertEqual(json.loads(stored)["hints"], {"image-data": "<omitted-image-bytes>"})
            self.assertEqual(json.loads(stored)["actions"], ["open"])
            self.assertEqual(json.loads(stored)["content"], "同学: 报名")
            self.assertTrue(json.loads(stored)["delivery_id"])

    def test_single_file_mount_loads_spool_from_config_volume(self):
        app = self.root / "app"
        app.mkdir()
        source = Path(__file__).parent
        entrypoint = app / "notify_forwarder.py"
        shutil.copyfile(source / entrypoint.name, entrypoint)
        shutil.copyfile(source / "spool.py", self.root / "spool.py")
        run = subprocess.run(
            [sys.executable, "-I", "-c",
             "import runpy, sys; runpy.run_path(sys.argv[1])", str(entrypoint)],
            env={**os.environ, "FORWARDER_CONFIG": str(self.settings)}, capture_output=True, text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_http_uses_bearer_and_does_not_follow_redirects(self):
        requests = []

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                data = self.rfile.read(int(self.headers["Content-Length"]))
                requests.append((self.path, self.headers["Authorization"], json.loads(data)))
                self.send_response(307 if self.path == "/redirect" else 200)
                self.send_header("Location", "/unexpected")
                self.end_headers()

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                self.write_config(f"http://127.0.0.1:{server.server_port}/redirect")
                self.assertEqual(post(target(self.settings), '{"content":"消息"}'), 307)
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(requests, [("/redirect", "Bearer fixture-key", {"content":"消息"})])

    def test_hub_receipt_required_before_advancing_fifo(self):
        requests = []
        duplicate = b'{"ok":true,"id":1,"duplicate":true}'
        invalid = [
            (b"", 0),
            (b"<html>upstream unavailable</html>", 0),
            (b'{"ok":false,"id":1,"duplicate":false}', 0),
            (b'{"ok":true,"id":true,"duplicate":false}', 0),
            (b'{"ok":true,"id":1}', 0),
            (duplicate, 1),  # valid JSON, but EOF before the declared length
            (duplicate.ljust(MAX_RESPONSE_BYTES + 1), 0),
        ]
        replies = iter([*invalid, (duplicate, 0), (b'{"ok":true,"id":2,"duplicate":false}', 0), (b"", 0)])

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append(data["delivery_id"])
                body, missing = next(replies)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body) + missing))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                self.write_config(base + "/webhooks/dingtalk")
                now = 10_000
                with Spool(self.database) as queue, closing(Sender(queue, self.settings, clock=lambda: now)) as sender:
                    first = queue.enqueue({"content": "first"})
                    second = queue.enqueue({"content": "second"})
                    for failures in range(1, len(invalid) + 1):
                        self.assertGreater(sender.step(), 0)
                        row = queue.next()
                        self.assertEqual((row["delivery_id"], row["failures"]), (first, failures))
                        now = row["retry_at_ms"]

                with Spool(self.database) as queue, closing(Sender(queue, self.settings, clock=lambda: now)) as sender:
                    self.assertEqual(sender.step(), 0)
                    self.assertEqual(queue.next()["delivery_id"], second)
                    self.assertEqual(sender.step(), 0)
                    self.assertIsNone(queue.next())
                    self.write_config(base + "/legacy")
                    third = queue.enqueue({"content": "legacy"})
                    self.assertEqual(sender.step(), 0)
                    self.assertIsNone(queue.next())
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(requests, [first] * (len(invalid) + 1) + [second, third])

    def test_idle_probe_reuses_connection_and_recovers_after_peer_close(self):
        requests = []

        class Receiver(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def reply(self, body=b""):
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                requests.append((self.client_address[1], self.path, self.headers.get("Authorization"), None))
                self.reply()

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.client_address[1], self.path, self.headers.get("Authorization"), data))
                self.reply(b'{"ok":true,"id":1,"duplicate":false}')
                if data["content"] == "close the socket":
                    self.close_connection = True

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server, Spool(self.database) as queue:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            sender = Sender(queue, self.settings)
            try:
                url = f"http://127.0.0.1:{server.server_port}/webhooks/dingtalk"
                self.write_config(url)
                self.assertEqual(sender.step(), 1)
                first = queue.enqueue({"content": "first"})
                self.assertEqual(sender.step(), 0)
                self.write_config(url, secret="fixture-rotated-key")
                second = queue.enqueue({"content": "close the socket"})
                self.assertEqual(sender.step(), 0)
                third = queue.enqueue({"content": "after reconnect"})
                self.assertEqual(sender.step(), 0)
                self.assertIsNone(queue.next())
            finally:
                sender.close()
                server.shutdown()
                worker.join()

        self.assertEqual(len(requests), 4)
        self.assertEqual(requests[0][1:], ("/healthz", None, None))
        self.assertEqual([entry[3]["delivery_id"] for entry in requests[1:]], [first, second, third])
        self.assertEqual([entry[2] for entry in requests[1:]], [
            "Bearer fixture-key", "Bearer fixture-rotated-key", "Bearer fixture-rotated-key",
        ])
        self.assertEqual(len({entry[0] for entry in requests[:3]}), 1)
        self.assertNotEqual(requests[3][0], requests[0][0])


if __name__ == "__main__":
    unittest.main()
