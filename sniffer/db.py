import os
from pathlib import Path

from sqlalchemy import create_engine, inspect, text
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
        connect_args={"check_same_thread": False} if target_url.startswith("sqlite") else {},
    )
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
