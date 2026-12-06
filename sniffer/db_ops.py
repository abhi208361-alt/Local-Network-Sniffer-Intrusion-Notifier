from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import sys

from .db import database_url


def _database_path(url: str) -> Path:
    if not url.startswith("sqlite:///"):
        raise ValueError("backup and restore currently support SQLite databases only")
    path = Path(url.removeprefix("sqlite:///"))
    if not path.is_absolute():
        path = Path.cwd() / path
    return path


def _integrity_check(connection: sqlite3.Connection) -> None:
    result = connection.execute("PRAGMA quick_check").fetchone()
    if not result or result[0] != "ok":
        raise RuntimeError(f"SQLite integrity check failed: {result[0] if result else 'no result'}")


def backup_database(url: str, destination: str | Path) -> Path:
    source_path = _database_path(url)
    if not source_path.is_file():
        raise FileNotFoundError(f"Database does not exist: {source_path}")
    backup_path = Path(destination).resolve()
    if backup_path == source_path.resolve():
        raise ValueError("Backup destination must differ from the live database")
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(source_path) as source, sqlite3.connect(backup_path) as target:
        _integrity_check(source)
        source.backup(target)
        _integrity_check(target)
    return backup_path


def restore_database(url: str, source: str | Path) -> Path:
    source_path = Path(source).resolve()
    target_path = _database_path(url).resolve()
    if not source_path.is_file():
        raise FileNotFoundError(f"Backup does not exist: {source_path}")
    if source_path == target_path:
        raise ValueError("Restore source must differ from the live database")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    pre_restore = target_path.with_name(f"{target_path.name}.pre-restore-{stamp}.bak")
    if target_path.exists():
        with sqlite3.connect(target_path) as current:
            _integrity_check(current)
            with sqlite3.connect(pre_restore) as backup:
                current.backup(backup)
    with sqlite3.connect(source_path) as backup, sqlite3.connect(target_path) as target:
        _integrity_check(backup)
        backup.backup(target)
        _integrity_check(target)
    return target_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe SQLite backup and restore")
    parser.add_argument("--database-url", default=database_url())
    subparsers = parser.add_subparsers(dest="action", required=True)
    backup = subparsers.add_parser("backup")
    backup.add_argument("--output", required=True)
    restore = subparsers.add_parser("restore")
    restore.add_argument("--input", required=True)
    args = parser.parse_args(argv)
    try:
        path = (
            backup_database(args.database_url, args.output)
            if args.action == "backup"
            else restore_database(args.database_url, args.input)
        )
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"Database {args.action} failed: {exc}", file=sys.stderr)
        return 1
    print(f"Database {args.action} completed: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
