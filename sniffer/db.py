import os
from pathlib import Path
import sqlite3
from datetime import datetime, timezone

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def database_url() -> str:
    configured = os.environ.get("SNIFFER_DATABASE_URL")
    if configured:
        return configured
    data_dir = Path(os.environ.get("SNIFFER_DATA_DIR", "data"))
    data_dir.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{(data_dir / 'monitor.db').resolve().as_posix()}"


def make_session_factory(url: str | None = None) -> sessionmaker:
    target_url = url or database_url()
    engine = create_engine(
        target_url,
        connect_args={"check_same_thread": False, "timeout": 30} if target_url.startswith("sqlite") else {},
    )
    if target_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def configure_sqlite(connection, _record) -> None:
            cursor = connection.cursor()
            cursor.execute("PRAGMA busy_timeout=30000")
            if engine.url.database not in (None, "", ":memory:"):
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


SessionLocal = make_session_factory()


def migrate_legacy_packet_metadata(engine) -> None:
    """Add optional metadata columns without rebuilding or discarding SQLite data."""
    inspector = inspect(engine)
    if "packet_metadata" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("packet_metadata")}
    additions = {
        "dns_query_length": "INTEGER",
        "dns_label_count": "INTEGER",
        "dns_max_label_length": "INTEGER",
    }
    with engine.begin() as connection:
        for name, column_type in additions.items():
            if name not in columns:
                connection.execute(text(f"ALTER TABLE packet_metadata ADD COLUMN {name} {column_type}"))


def _sqlite_backup(engine, backup_path: Path) -> None:
    source = sqlite3.connect(engine.url.database)
    target = sqlite3.connect(backup_path)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()


def run_migrations(engine) -> None:
    """Back up an existing SQLite file and apply the packaged additive Alembic revisions."""
    import sniffer.models  # noqa: F401 - registers all models with Base.metadata

    if engine.dialect.name == "sqlite" and engine.url.database not in (None, "", ":memory:"):
        database_path = Path(engine.url.database)
        if database_path.exists():
            inspector = inspect(engine)
            has_application_tables = any(
                name != "alembic_version" for name in inspector.get_table_names()
            )
            if has_application_tables and "alembic_version" not in inspector.get_table_names():
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
                backup_path = database_path.with_name(f"{database_path.name}.pre-migration-{stamp}.bak")
                _sqlite_backup(engine, backup_path)

    config = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", engine.url.render_as_string(hide_password=False).replace("%", "%%"))
    with engine.connect() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


def cleanup_retention(sessions: sessionmaker, retention_days: int) -> dict[str, int]:
    """Delete only expired packet/event history when retention is explicitly enabled."""
    if retention_days < 0:
        raise ValueError("retention_days cannot be negative")
    if retention_days == 0:
        return {"packets": 0, "events": 0, "device_history": 0}
    from datetime import timedelta
    from sniffer.models import DeviceHistory, PacketMetadata, SecurityEvent
    from sqlalchemy import delete

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    with sessions() as session, session.begin():
        packets = session.execute(delete(PacketMetadata).where(PacketMetadata.observed_at < cutoff)).rowcount or 0
        events = session.execute(delete(SecurityEvent).where(SecurityEvent.created_at < cutoff)).rowcount or 0
        history = session.execute(delete(DeviceHistory).where(DeviceHistory.observed_at < cutoff)).rowcount or 0
    return {"packets": packets, "events": events, "device_history": history}
