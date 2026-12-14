import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from spool import Spool


class LegacyImportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "spool.db"
        self.cache = Path(temp.name) / "unsent_cache.jsonl"

    def test_unencodable_records_do_not_block_fifo_or_replay_on_restart(self):
        bad = [
            br'{"content":"\ud800"}',
            br'{"delivery_id":"\udc00","content":"bad id"}',
            b'{"content":"bad hints","hints":{"value":NaN}}',
            b'{"content":"bad hints","hints":{"value":1e999}}',
        ]
        original = b"\n".join([
            b'{"delivery_id":"old","content":"first"}',
            *bad,
            br'{"content":"last \ud83c\udf31"}',
        ])
        self.cache.write_bytes(original)
        with Spool(self.database) as queue:
            self.assertEqual(queue.import_legacy(self.cache), (2, len(bad)))
            first = queue.next()
            self.assertEqual(first["delivery_id"], "old")
            queue.delivered(first)
            last = queue.next()
            self.assertEqual(json.loads(last["payload"])["content"], "last 🌱")
            queue.delivered(last)

        with Spool(self.database) as queue:
            self.assertEqual(queue.import_legacy(self.cache), (0, 0))
            self.assertIsNone(queue.next())
            rows = queue.db.execute("SELECT payload, reason FROM dead_letter")
            self.assertCountEqual([tuple(row) for row in rows], [(line, "invalid_legacy_record") for line in bad])
        self.assertEqual(self.cache.read_bytes(), original)

    def test_parser_recursion_error_quarantines_only_that_record(self):
        # The JSON decoder's nesting limit depends on the Python build.
        bad = b'{"hints":[[]]}'
        self.cache.write_bytes(bad + b'\n{"content":"still valid"}')
        with Spool(self.database) as queue:
            with patch("spool.json.loads", side_effect=[RecursionError(), {"content": "still valid"}]):
                self.assertEqual(queue.import_legacy(self.cache), (1, 1))
            self.assertEqual(queue.db.execute("SELECT payload FROM dead_letter").fetchone()[0], bad)
            self.assertEqual(json.loads(queue.next()["payload"])["content"], "still valid")

    def test_storage_failure_rolls_back_fingerprints_and_pending_rows(self):
        self.cache.write_bytes(b'{"content":"first"}\n{"content":"second"}')
        with Spool(self.database) as queue:
            queue.db.execute("""
                CREATE TRIGGER fail_second BEFORE INSERT ON outbox
                WHEN (SELECT count(*) FROM outbox) = 1
                BEGIN SELECT RAISE(ABORT, 'write failed'); END
            """)
            with self.assertRaises(sqlite3.IntegrityError):
                queue.import_legacy(self.cache)
            self.assertIsNone(queue.next())
            queue.db.execute("DROP TRIGGER fail_second")
            self.assertEqual(queue.import_legacy(self.cache), (2, 0))
