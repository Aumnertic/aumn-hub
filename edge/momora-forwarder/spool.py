import hashlib
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    enqueued_at_ms INTEGER NOT NULL,
    failures INTEGER NOT NULL DEFAULT 0,
    retry_at_ms INTEGER NOT NULL DEFAULT 0,
    last_status INTEGER
);
CREATE TABLE IF NOT EXISTS dead_letter (
    delivery_id TEXT PRIMARY KEY,
    outbox_id INTEGER,
    payload BLOB NOT NULL,
    enqueued_at_ms INTEGER NOT NULL,
    failed_at_ms INTEGER NOT NULL,
    status INTEGER NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS legacy_imports (fingerprint TEXT PRIMARY KEY);
"""


def now_ms():
    return time.time_ns() // 1_000_000


class Spool:
    def __init__(self, path):
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        self.db = sqlite3.connect(path, timeout=5)
        self.db.row_factory = sqlite3.Row
        try:
            if self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("The forwarder spool requires SQLite WAL support")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.executescript(SCHEMA)
        except BaseException:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def enqueue(self, event):
        delivery_id = event.get("delivery_id") or str(uuid.uuid4())
        with self.db:
            self._insert(event, delivery_id, now_ms())
        return delivery_id

    def _insert(self, event, delivery_id, enqueued_at_ms, *, allow_nan=True):
        payload = {**event, "delivery_id": delivery_id}
        title = payload.get("title", "")
        body = payload.get("content", "")
        payload.setdefault("text", f"[{title}] {body}" if title else body)
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=allow_nan)
        self.db.execute(
            """INSERT INTO outbox (delivery_id, payload, enqueued_at_ms)
               VALUES (?, ?, ?) ON CONFLICT(delivery_id) DO NOTHING""",
            (delivery_id, encoded, enqueued_at_ms),
        )

    def import_legacy(self, path):
        """Import the legacy unsent JSONL without truncating it or replaying it on every restart."""
        try:
            cache = Path(path).open("rb")
        except FileNotFoundError:
            return (0, 0)
        pending = invalid = 0
        with cache, self.db:
            for line in cache:
                line = line.strip()
                if not line:
                    continue
                digest = hashlib.sha256(line).hexdigest()
                inserted = self.db.execute(
                    "INSERT OR IGNORE INTO legacy_imports (fingerprint) VALUES (?)", (digest,)
                ).rowcount
                if not inserted:
                    continue
                fallback_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aumn-hub:legacy:{digest}"))
                captured = now_ms()
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise ValueError("Expected a JSON object")
                    original_id = event.get("delivery_id")
                    delivery_id = original_id if isinstance(original_id, str) and original_id else fallback_id
                    self._insert(event, delivery_id, captured, allow_nan=False)
                except (ValueError, RecursionError):
                    # Even parsed JSON can fail during serialization or UTF-8
                    # binding (e.g. an unpaired surrogate in the supplied ID).
                    # SQLite errors must still roll back the whole import.
                    self.db.execute(
                        """INSERT INTO dead_letter
                           (delivery_id, payload, enqueued_at_ms, failed_at_ms, status, reason)
                           VALUES (?, ?, ?, ?, 400, 'invalid_legacy_record')""",
                        (fallback_id, line, captured, captured),
                    )
                    invalid += 1
                else:
                    pending += 1
        return pending, invalid

    def next(self):
        return self.db.execute("SELECT * FROM outbox ORDER BY id LIMIT 1").fetchone()

    def delivered(self, row):
        with self.db:
            self.db.execute("DELETE FROM outbox WHERE id = ?", (row["id"],))

    def reject(self, row, status, when):
        with self.db:
            self.db.execute(
                """INSERT INTO dead_letter (delivery_id, outbox_id, payload, enqueued_at_ms,
                                            failed_at_ms, status, reason)
                   SELECT delivery_id, id, payload, enqueued_at_ms, ?, ?, 'http_rejection'
                   FROM outbox WHERE id = ?
                   ON CONFLICT(delivery_id) DO UPDATE SET
                     outbox_id = excluded.outbox_id, payload = excluded.payload,
                     enqueued_at_ms = excluded.enqueued_at_ms, failed_at_ms = excluded.failed_at_ms,
                     status = excluded.status, reason = excluded.reason""",
                (when, status, row["id"]),
            )
            self.db.execute("DELETE FROM outbox WHERE id = ?", (row["id"],))

    def retry(self, row, status, retry_at_ms):
        with self.db:
            self.db.execute(
                """UPDATE outbox SET failures = failures + 1, retry_at_ms = ?, last_status = ?
                   WHERE id = ?""",
                (retry_at_ms, status, row["id"]),
            )
