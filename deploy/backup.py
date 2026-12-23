#!/usr/bin/env python3
import fcntl
import os
import re
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time
import tomllib
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
KEEP_SECONDS = 14 * 24 * 60 * 60


def resolve_target():
    profile = os.environ.get("AUMN_HUB_PROFILE", "").strip()
    config_env = os.environ.get("AUMN_HUB_CONFIG", "").strip()
    db_env = os.environ.get("AUMN_HUB_DB", "").strip()
    dir_env = os.environ.get("AUMN_HUB_BACKUP_DIR", "").strip()
    profiles_dir_env = os.environ.get("AUMN_HUB_PROFILES_DIR", "").strip()

    chosen = sum(bool(x) for x in (profile, config_env, db_env))
    if chosen == 0:
        raise SystemExit(
            "Explicit target required: set AUMN_HUB_PROFILE, AUMN_HUB_CONFIG, "
            "or AUMN_HUB_DB with AUMN_HUB_BACKUP_DIR"
        )
    if chosen > 1:
        raise SystemExit(
            "Specify only one of AUMN_HUB_PROFILE, AUMN_HUB_CONFIG, or AUMN_HUB_DB"
        )

    if profile:
        if not PROFILE_RE.match(profile):
            raise SystemExit(f"Invalid AUMN_HUB_PROFILE: {profile}")
        if profiles_dir_env:
            profiles_dir = Path(profiles_dir_env).expanduser().resolve()
        elif os.environ.get("HOME"):
            profiles_dir = (Path(os.environ["HOME"]) / ".aumn/hub/profiles").resolve()
        else:
            raise SystemExit("AUMN_HUB_PROFILES_DIR or HOME is required with AUMN_HUB_PROFILE")
        profile_dir = profiles_dir / profile
        config_path = profile_dir / "hub.toml"
        database = db_from_config(config_path)
        directory = Path(dir_env).expanduser() if dir_env else profile_dir / "backups"
        prefix = f"hub-{profile}"
        return database, directory, prefix

    if config_env:
        config_path = Path(config_env).expanduser().resolve()
        base_dir = config_path.parent
        database = db_from_config(config_path)
        label = base_dir.name
        if not PROFILE_RE.match(label):
            label = "custom"
        directory = Path(dir_env).expanduser() if dir_env else base_dir / "backups"
        prefix = f"hub-{label}"
        return database, directory, prefix

    if not dir_env:
        raise SystemExit("AUMN_HUB_BACKUP_DIR is required when using AUMN_HUB_DB")
    prefix = os.environ.get("AUMN_HUB_BACKUP_PREFIX", "hub").strip()
    if not PROFILE_RE.match(prefix):
        raise SystemExit(f"Invalid AUMN_HUB_BACKUP_PREFIX: {prefix}")
    return Path(db_env).expanduser(), Path(dir_env).expanduser(), prefix


def db_from_config(config_path):
    with config_path.open("rb") as handle:
        cfg = tomllib.load(handle)
    raw_db = Path(cfg.get("db_path", "hub.db")).expanduser()
    if not raw_db.is_absolute():
        raw_db = config_path.parent / raw_db
    return raw_db


def create_snapshot(database, directory, prefix):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=directory) as tmp:
        staged = Path(tmp) / "hub.db"
        with closing(
            sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
        ) as source:
            source.execute("VACUUM INTO ?", (str(staged),))
        with closing(sqlite3.connect(staged)) as check:
            if check.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise RuntimeError("SQLite snapshot failed quick_check")
        compressed = Path(tmp) / "hub.db.zst"
        subprocess.run(["zstd", "-q", str(staged), "-o", str(compressed)], check=True)
        subprocess.run(["zstd", "-q", "-t", str(compressed)], check=True)
        with compressed.open("rb") as archive:
            os.fsync(archive.fileno())
        final = directory / f"{prefix}-{stamp}.db.zst"
        os.link(compressed, final)
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return final


def sync_snapshots(directory, snapshot_glob, remotes):
    failed = 0
    for remote in remotes:
        proc = subprocess.run(
            [
                "rclone",
                "copy",
                "--include",
                snapshot_glob,
                "--immutable",
                str(directory),
                remote,
            ],
            check=False,
        )
        failed += proc.returncode != 0
    if failed:
        raise RuntimeError(f"Snapshot sync failed for {failed} configured remote(s)")


def expire_snapshots(directory, snapshot_glob):
    cutoff = time.time() - KEEP_SECONDS
    for snapshot in directory.glob(snapshot_glob):
        if snapshot.is_file() and snapshot.stat().st_mtime < cutoff:
            snapshot.unlink()


def main():
    os.umask(0o077)
    database, directory, prefix = resolve_target()
    snapshot_glob = f"{prefix}-*.db.zst"
    remotes = shlex.split(os.environ.get("AUMN_HUB_BACKUP_REMOTES", ""))
    if any(":" not in remote or remote.startswith(("-", ":")) for remote in remotes):
        raise ValueError("Backup destinations must be named rclone remotes")
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".backup.lockfile").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        snapshot = create_snapshot(database, directory, prefix)
        print(f"Created {snapshot.name}", flush=True)
        try:
            sync_snapshots(directory, snapshot_glob, remotes)
        finally:
            expire_snapshots(directory, snapshot_glob)


if __name__ == "__main__":
    try:
        main()
    except SystemExit as err:
        if isinstance(err.code, str):
            print(err.code, file=sys.stderr)
            raise SystemExit(2) from None
        raise
