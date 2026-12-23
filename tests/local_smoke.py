"""Exercise release CLI latency, spool redelivery and snapshot restore on loopback."""
import argparse
import json
import os
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from contextlib import closing, contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "edge" / "momora-forwarder"))
from notify_forwarder import Sender, post, target
from spool import Spool


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
SMOKE_CLIENT_TOKEN = "smoke-readwrite-token"


def expect(condition, detail):
    if not condition:
        raise AssertionError(detail)


def get_health(base):
    with OPENER.open(f"{base}/healthz", timeout=0.5) as response:
        return json.load(response)


@contextmanager
def hub(binary, directory, base, config_file):
    logs = directory / "hub.log"
    with logs.open("ab") as output:
        process = subprocess.Popen(
            [binary, "serve", "--config", config_file],
            env={
                **os.environ,
                "SMOKE_TOKEN": "test-only",
                "SMOKE_RW_TOKEN": SMOKE_CLIENT_TOKEN,
                "RUST_LOG": "info",
            },
            stdout=output, stderr=output,
        )
        try:
            until = time.monotonic() + 7
            while time.monotonic() < until and process.poll() is None:
                try:
                    get_health(base)
                    break
                except OSError:
                    time.sleep(0.02)
            else:
                raise RuntimeError(logs.read_text(encoding="utf-8"))
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def cli(binary, uds, *args):
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("AUMN_HUB_URL", "AUMN_HUB_SOCKET", "AUMN_HUB_PROFILE", "AUMN_HUB_CONFIG")
    }
    env["AUMN_HUB_TOKEN"] = SMOKE_CLIENT_TOKEN
    return json.loads(subprocess.check_output([binary, "--socket", uds, *args, "--json"], env=env))


def verify_replay(directory, base, database):
    path = directory / "d1.jsonl"
    raw = ' { "title":"回灌测试群", "content":"第一条通知", "actions":[] } '
    path.write_text(json.dumps({"id": 12, "raw_json": raw}) + "\n", encoding="utf-8")
    command = [sys.executable, ROOT / "deploy/replay-dingtalk.py", path, "--url", f"{base}/webhooks/dingtalk"]
    env = {**os.environ, "WEBHOOK_SECRET": "test-only"}
    first = json.loads(subprocess.check_output(command, env=env))
    repeated = json.loads(subprocess.check_output(command, env=env))
    expect(first == {"last_d1_id": 12, "inserted": 1, "duplicates": 0}, "D1 replay did not insert the row")
    expect(repeated == {"last_d1_id": 12, "inserted": 0, "duplicates": 1}, "D1 replay was not idempotent")
    with closing(sqlite3.connect(database)) as source:
        expect(source.execute("SELECT raw_json FROM inbox_events WHERE id=1").fetchone() == (raw,),
               "D1 replay changed the original JSON bytes")


def verify_snapshot(directory, database):
    backups = directory / "backups"
    backups.mkdir()
    expired = backups / "hub-expired.db.zst"
    expired.write_bytes(b"placeholder for retention")
    old = time.time() - 15 * 24 * 60 * 60
    os.utime(expired, (old, old))

    tools = directory / "bin"
    tools.mkdir()
    rclone = tools / "rclone"
    rclone.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$SMOKE_RCLONE_LOG\"\n", encoding="utf-8")
    rclone.chmod(0o700)
    sync_log = directory / "rclone.log"
    backup_env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("AUMN_HUB_PROFILE", "AUMN_HUB_PROFILES_DIR", "AUMN_HUB_CONFIG")
    }
    backup_env.update({
        "AUMN_HUB_DB": str(database),
        "AUMN_HUB_BACKUP_DIR": str(backups),
        "AUMN_HUB_BACKUP_REMOTES": "drive:private/aumn-hub r2:private-test",
        "PATH": f"{tools}:{os.environ['PATH']}",
        "SMOKE_RCLONE_LOG": str(sync_log),
    })
    subprocess.run([sys.executable, ROOT / "deploy/backup.py"], check=True, env=backup_env)
    log = sync_log.read_text(encoding="utf-8").splitlines()
    expect("drive:private/aumn-hub" in log and "r2:private-test" in log, "missing offsite sync invocation")
    expect(log.count("--immutable") == 2, "offsite archives should not be replaced")
    expect(not expired.exists(), "local retention did not expire old archive")
    archive, = backups.glob("hub-*.db.zst")
    restored = directory / "restored.db"
    subprocess.run(["zstd", "-qd", archive, "-o", restored], check=True)
    with closing(sqlite3.connect(restored)) as verified:
        expect(verified.execute("PRAGMA quick_check").fetchone()[0] == "ok", "restored SQLite is invalid")
        expect(verified.execute("SELECT count(*) FROM inbox_events").fetchone()[0] == 52, "snapshot lost rows")
        cursor = verified.execute("SELECT last_event_id FROM consumer_cursors WHERE consumer_id='test-hook'").fetchone()
        expect(cursor == (51,), "snapshot lost consumer state")
        if any("ENABLE_FTS5" in opt for opt, in verified.execute("PRAGMA compile_options")):
            expect(verified.execute(
                "SELECT count(*) FROM inbox_events_fts WHERE inbox_events_fts MATCH '报名'"
            ).fetchone()[0] == 1, "snapshot lost FTS data")


def run(binary, samples):
    with tempfile.TemporaryDirectory(prefix="hub.", dir="/tmp") as temp:
        directory = Path(temp)
        uds, db, config = (directory / name for name in ("hub.sock", "hub.db", "hub.toml"))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{listener.getsockname()[1]}"
        base = f"http://{address}"
        config.write_text(
            f'listen = "{address}"\nuds_path = "{uds}"\ndb_path = "{db}"\n'
            '[[tokens]]\nscope = "webhook:dingtalk"\nenv = "SMOKE_TOKEN"\n'
            '[[tokens]]\nscope = "readwrite"\nenv = "SMOKE_RW_TOKEN"\n',
            encoding="utf-8",
        )
        settings = directory / "edge.json"
        settings.write_text(json.dumps({
            "webhook_url": f"{base}/webhooks/dingtalk", "secret_type": "bearer", "secret": "test-only",
        }), encoding="utf-8")
        spool = directory / "spool.db"
        clock = 1_000_000

        with hub(binary, directory, base, config), Spool(spool) as edge:
            verify_replay(directory, base, db)
            sender = Sender(edge, settings, clock=lambda: clock)
            for index in range(1, 50):
                edge.enqueue({
                    "title": "本地验证群", "content": f"测试员: 第 {index} 条消息",
                    "actions": ["dingtalk_new_message$$12345$$" + str(index) + "$$1796000000000"],
                })
                expect(sender.step() == 0, "fixture did not reach Hub")
            timings = []
            for _ in range(samples):
                start = time.perf_counter_ns()
                page = cli(binary, uds, "unread")
                timings.append((time.perf_counter_ns() - start) / 1_000_000)
                expect(len(page["events"]) == 50, "CLI unread response has the wrong page size")
            p95 = statistics.quantiles(timings, n=100, method="inclusive")[94]
            print(f"CLI unread, 50 events, {samples} runs: median={statistics.median(timings):.3f} ms p95={p95:.3f} ms",
                  flush=True)

            first = edge.enqueue({"title": "演练", "content": "重启后重送报名表", "actions": []})
            # Simulate a sender exit after the server committed and before local deletion.
            expect(post(target(settings), edge.next()["payload"]) == 200, "fixture did not reach Hub")
            expect(get_health(base)["latest_event_id"] == 51 and edge.next()["delivery_id"] == first,
                   "could not create the uncertain delivery window")

        with Spool(spool) as edge:
            second = edge.enqueue({"title": "演练", "content": "服务离线期间入队", "actions": []})
            sender = Sender(edge, settings, clock=lambda: clock)
            expect(sender.step() > 0, "outage unexpectedly acknowledged")
            expect(edge.next()["failures"] == 1 and edge.next()["delivery_id"] == first, "queue head was lost")
            clock = edge.next()["retry_at_ms"]

        with hub(binary, directory, base, config), Spool(spool) as edge:
            sender = Sender(edge, settings, clock=lambda: clock)
            expect(sender.step() == 0 and edge.next()["delivery_id"] == second, "FIFO recovery failed")
            expect(sender.step() == 0 and edge.next() is None, "backlog did not drain")
            expect(get_health(base)["latest_event_id"] == 52, "recovery lost or duplicated events")
            expect(cli(binary, uds, "ack", "--consumer", "test-hook", "--id", "51")["last_event_id"] == 51,
                   "cursor did not advance")
            page = cli(binary, uds, "unread", "--consumer", "test-hook")
            expect([event["id"] for event in page["events"]] == [52], "cursor page is incorrect")
            verify_snapshot(directory, db)
        print("Loopback restart, idempotent outbox replay and snapshot restore passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=ROOT / "target/release/aumn-hub")
    parser.add_argument("--samples", type=int, default=100)
    options = parser.parse_args()
    if options.samples < 2:
        parser.error("--samples must be at least 2")
    run(options.bin.resolve(), options.samples)
