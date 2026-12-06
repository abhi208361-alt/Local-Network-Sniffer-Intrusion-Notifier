# Database operations

## Database location and migrations

By default, SQLite is stored at `data/monitor.db` (`SNIFFER_DATA_DIR`). `SNIFFER_DATABASE_URL` can override the SQLAlchemy URL; current backup/restore commands support SQLite only. The application does not load `.env` files automatically.

On startup, the app runs `alembic upgrade head`. The additive baseline creates missing tables and adds missing columns without replacing existing tables or deleting rows. Before upgrading an existing, unstamped SQLite database, startup creates `monitor.db.pre-migration-<UTC timestamp>.bak` beside the live database using SQLite's online backup API. A failed migration leaves the safety backup and surfaces the startup error. The baseline intentionally refuses a destructive downgrade.

For a fresh schema or migration check during development:

```powershell
alembic upgrade head
alembic check
```

The app uses SQLite WAL mode, a 30-second busy timeout, and SQLAlchemy sessions scoped to each operation. Keep the service single-process; do not use multiple application workers against the local SQLite store.

## Persistence queue and health

Capture callbacks do not write to the database. A bounded metadata queue (capacity 4,096) feeds a single worker, which batches up to 64 packets and their detections in one transaction. Batch collection waits at most 10 ms. Queue drops, failed records, in-flight work, batch counts, and the last error are available from `GET /api/health` and `GET /api/capture`.

The capture queue (1,024 metadata records) and discovery queue (512 observations) are also bounded. Queue overflow is counted; dropped metadata means the recorded history is incomplete. Shutdown stops capture first, drains persistence, then drains discovery.

## Retention

Retention is disabled by default to avoid deleting records unexpectedly. Set `SNIFFER_RETENTION_DAYS` to a positive integer to delete packet metadata, security events, and device history older than that many days during startup. Trust labels, current device inventory, detection configuration, and suppression audit records are not deleted by this policy. Back up before enabling retention.

## Backup and restore

Stop the application before restore. Use the same database URL as the running application:

```powershell
python -m sniffer.db_ops --database-url sqlite:///data/monitor.db backup --output backups\monitor.db
python -m sniffer.db_ops --database-url sqlite:///data/monitor.db restore --input backups\monitor.db
```

The default database URL can be omitted when `SNIFFER_DATA_DIR` is set in the shell. Backup and restore validate the SQLite `quick_check`. Restore creates a timestamped `.pre-restore-<UTC timestamp>.bak` copy of an existing database before replacing its contents. Keep backups on protected storage and verify a recovery copy in a separate location before relying on it.

The restore operation copies SQLite pages into the configured database. It does not merge rows, replay WAL from an actively running process, or restore from a corrupt source; stop the app and preserve the original database before recovery.

## Recovery

1. Stop the API and frontend.
2. Copy the live database and any `.pre-migration-*.bak` / `.pre-restore-*.bak` files to protected storage.
3. Run `python -m sniffer.db_ops ... backup` if the database passes integrity checks.
4. Restore a verified backup, then start the application so Alembic can apply pending additive revisions.
5. Check `/api/health`, inventory, event counts, and queue metrics before resuming capture.

Never delete or replace the only copy of a local monitoring database as a routine migration step.
