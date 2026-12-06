"""Adopt existing databases and create the initial additive schema."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect, text

revision = "0001_additive_baseline"
down_revision = None
branch_labels = None
depends_on = None

_LEGACY_DEFAULTS = {
    "acknowledged": "0",
    "analyst_notes": "NULL",
    "category": "'legacy_event'",
    "confidence": "0.25",
    "cooldown_seconds": "30",
    "created_at": "'1970-01-01 00:00:00'",
    "description": "'Legacy record'",
    "discovery_source": "'legacy'",
    "enabled": "1",
    "evidence": "''",
    "evidence_fields": "'{}'",
    "false_positive": "0",
    "first_seen": "'1970-01-01 00:00:00'",
    "last_seen": "'1970-01-01 00:00:00'",
    "name": "'legacy_rule'",
    "observation_status": "'stale'",
    "observed_at": "'1970-01-01 00:00:00'",
    "packet_length": "0",
    "protocol": "'OTHER'",
    "risk_explanation": "''",
    "risk_score": "0",
    "severity": "'informational'",
    "threshold": "1",
    "trusted": "0",
    "trust_state": "'unclassified'",
    "window_seconds": "10",
}


def _baseline_metadata() -> sa.MetaData:
    """Frozen v1 schema; future model changes belong in a new revision."""
    metadata = sa.MetaData()
    devices = sa.Table(
        "devices", metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("ip_address", sa.String(45), nullable=True),
        sa.Column("ipv4_address", sa.String(45)),
        sa.Column("ipv6_address", sa.String(45)),
        sa.Column("mac_address", sa.String(17)),
        sa.Column("hostname", sa.String(255)),
        sa.Column("vendor", sa.String(255)),
        sa.Column("network_interface", sa.String(128)),
        sa.Column("discovery_source", sa.String(32), nullable=False, server_default="api_observation"),
        sa.Column("observation_status", sa.String(24), nullable=False, server_default="observed"),
        sa.Column("trust_state", sa.String(16), nullable=False, server_default="unclassified"),
        sa.Column("confidence", sa.Float, nullable=False, server_default="0.25"),
        sa.Column("analyst_notes", sa.Text),
        sa.Column("trusted", sa.Boolean, nullable=False, server_default="0"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
    )
    sa.Index("ix_devices_ip_address", devices.c.ip_address)
    sa.Index("ix_devices_mac_address", devices.c.mac_address)
    sa.Index("ix_devices_last_seen", devices.c.last_seen)
    sa.Index("ix_devices_interface_ip", devices.c.network_interface, devices.c.ip_address)

    history = sa.Table(
        "device_history", metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_id", sa.Integer, sa.ForeignKey("devices.id"), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("ipv4_address", sa.String(45)),
        sa.Column("ipv6_address", sa.String(45)),
        sa.Column("mac_address", sa.String(17)),
        sa.Column("network_interface", sa.String(128)),
        sa.Column("discovery_source", sa.String(32), nullable=False),
        sa.Column("observation_status", sa.String(24), nullable=False),
        sa.Column("trust_state", sa.String(16), nullable=False, server_default="unclassified"),
        sa.Column("confidence", sa.Float, nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
    )
    sa.Index("ix_device_history_device_time", history.c.device_id, history.c.observed_at)

    packets = sa.Table(
        "packet_metadata", metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
        sa.Column("source_ip", sa.String(45)),
        sa.Column("destination_ip", sa.String(45)),
        sa.Column("source_port", sa.Integer),
        sa.Column("destination_port", sa.Integer),
        sa.Column("protocol", sa.String(12), nullable=False, server_default="OTHER"),
        sa.Column("packet_length", sa.Integer, nullable=False, server_default="0"),
        sa.Column("tcp_flags", sa.String(16)),
        sa.Column("source_mac", sa.String(17)),
        sa.Column("dns_query_length", sa.Integer),
        sa.Column("dns_label_count", sa.Integer),
        sa.Column("dns_max_label_length", sa.Integer),
        sa.Column("interface", sa.String(128)),
    )
    sa.Index("ix_packets_observed_at", packets.c.observed_at)
    sa.Index("ix_packet_metadata_source_ip", packets.c.source_ip)
    sa.Index("ix_packet_metadata_destination_ip", packets.c.destination_ip)
    sa.Index("ix_packet_metadata_protocol", packets.c.protocol)

    events = sa.Table(
        "security_events", metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("rule_id", sa.String(64)),
        sa.Column("category", sa.String(64), nullable=False, server_default="legacy_event"),
        sa.Column("severity", sa.String(16), nullable=False, server_default="informational"),
        sa.Column("description", sa.Text, nullable=False, server_default="Legacy record"),
        sa.Column("source_ip", sa.String(45)),
        sa.Column("destination_ip", sa.String(45)),
        sa.Column("protocol", sa.String(12)),
        sa.Column("evidence", sa.Text, nullable=False, server_default=""),
        sa.Column("evidence_fields", sa.Text, nullable=False, server_default="{}"),
        sa.Column("risk_score", sa.Integer, nullable=False, server_default="0"),
        sa.Column("risk_explanation", sa.Text, nullable=False, server_default=""),
        sa.Column("acknowledged", sa.Boolean, nullable=False, server_default="0"),
        sa.Column("false_positive", sa.Boolean, nullable=False, server_default="0"),
        sa.Column("analyst_notes", sa.Text),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
    )
    sa.Index("ix_events_created_at", events.c.created_at)
    sa.Index("ix_security_events_rule_id", events.c.rule_id)
    sa.Index("ix_security_events_category", events.c.category)
    sa.Index("ix_security_events_severity", events.c.severity)

    rules = sa.Table(
        "detection_rules", metadata,
        sa.Column("name", sa.String(64), primary_key=True),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("threshold", sa.Integer, nullable=False, server_default="1"),
        sa.Column("window_seconds", sa.Float, nullable=False, server_default="10"),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("cooldown_seconds", sa.Float, nullable=False, server_default="30"),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
    )

    exclusions = sa.Table(
        "detection_exclusions", metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("source_ip", sa.String(45), nullable=False),
        sa.Column("rule_id", sa.String(64)),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
    )
    sa.Index("ix_exclusions_source_expiry", exclusions.c.source_ip, exclusions.c.expires_at)

    sa.Table(
        "suppression_audit", metadata,
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("target", sa.String(128), nullable=False),
        sa.Column("details", sa.Text, nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
    )
    sa.Table(
        "app_settings", metadata,
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", sa.Text, nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default="1970-01-01 00:00:00"),
    )
    return metadata


def upgrade() -> None:
    metadata = _baseline_metadata()
    bind = op.get_bind()
    inspector = inspect(bind)
    existing_tables = set(inspector.get_table_names())
    metadata.create_all(bind=bind, checkfirst=True)
    preparer = bind.dialect.identifier_preparer

    for table in metadata.sorted_tables:
        if table.name not in existing_tables:
            continue
        columns = {column["name"] for column in inspect(bind).get_columns(table.name)}
        trust_state_missing = table.name == "devices" and "trust_state" not in columns
        for column in table.columns:
            if column.name in columns:
                continue
            table_name = preparer.quote(table.name)
            column_name = preparer.quote(column.name)
            column_type = column.type.compile(dialect=bind.dialect)
            default = _LEGACY_DEFAULTS.get(column.name)
            if table.name == "detection_rules" and column.name == "severity":
                default = "'medium'"
            default_clause = f" DEFAULT {default}" if default is not None else ""
            op.execute(text(
                f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_type}{default_clause}"
            ))
            if column.name == "name":
                op.execute(text(
                    f"UPDATE {table_name} SET {column_name} = 'legacy-' || rowid "
                    f"WHERE {column_name} = 'legacy_rule'"
                ))
        if trust_state_missing and "trusted" in columns:
            table_name = preparer.quote(table.name)
            op.execute(text(
                f"UPDATE {table_name} SET trust_state = 'trusted' WHERE trusted = 1"
            ))

    metadata.create_all(bind=bind, checkfirst=True)
    inspector = inspect(bind)
    for table in metadata.sorted_tables:
        if table.name not in inspector.get_table_names():
            continue
        existing_indexes = {index["name"] for index in inspect(bind).get_indexes(table.name)}
        for index in table.indexes:
            if index.name not in existing_indexes:
                index.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    raise RuntimeError("The additive baseline cannot be downgraded without risking existing data")
