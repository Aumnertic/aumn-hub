#!/usr/bin/env python3
import fcntl
import os
import shlex
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


SNAPSHOT_GLOB = "hub-*.db.zst"
KEEP_SECONDS = 14 * 24 * 60 * 60


def create_snapshot(database, directory):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=directory) as tmp:
        staged = Path(tmp) / "hub.db"
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)) as source:
            source.execute("VACUUM INTO ?", (str(staged),))
        with closing(sqlite3.connect(staged)) as check:
            if check.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise RuntimeError("SQLite snapshot failed quick_check")
        compressed = Path(tmp) / "hub.db.zst"
        subprocess.run(["zstd", "-q", str(staged), "-o", str(compressed)], check=True)
        with compressed.open("rb") as archive:
            os.fsync(archive.fileno())
        final = directory / f"hub-{stamp}.db.zst"
        os.replace(compressed, final)
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return final


def sync_snapshots(directory, remotes):
    failed = 0
    for remote in remotes:
        proc = subprocess.run(
            ["rclone", "copy", "--include", SNAPSHOT_GLOB, "--immutable", str(directory), remote],
            check=False,
        )
        failed += proc.returncode != 0
    if failed:
        raise RuntimeError(f"Snapshot sync failed for {failed} configured remote(s)")


def expire_snapshots(directory):
    cutoff = time.time() - KEEP_SECONDS
    for snapshot in directory.glob(SNAPSHOT_GLOB):
        if snapshot.is_file() and snapshot.stat().st_mtime < cutoff:
            snapshot.unlink()


def main():
    os.umask(0o077)
    database = Path(os.environ.get("AUMN_HUB_DB", "/var/lib/aumn-hub/hub.db"))
    directory = Path(os.environ.get("AUMN_HUB_BACKUP_DIR", "/var/lib/aumn-hub/backups"))
    remotes = shlex.split(os.environ.get("AUMN_HUB_BACKUP_REMOTES", ""))
    if any(":" not in remote or remote.startswith(("-", ":")) for remote in remotes):
        raise ValueError("Backup destinations must be named rclone remotes")
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".backup.lockfile").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        snapshot = create_snapshot(database, directory)
        print(f"Created {snapshot.name}", flush=True)
        try:
            sync_snapshots(directory, remotes)
        finally:
            expire_snapshots(directory)


if __name__ == "__main__":
    main()
