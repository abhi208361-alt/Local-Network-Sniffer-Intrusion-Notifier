"""Add SOC incident, intelligence, report, and audit workspaces."""

from alembic import op
import sqlalchemy as sa

revision = "0002_soc_workspaces"
down_revision = "0001_additive_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("priority", sa.String(16), nullable=False, server_default="normal"),
        sa.Column("status", sa.String(32), nullable=False, server_default="NEW"),
        sa.Column("assigned_analyst", sa.String(128)),
        sa.Column("resolution_summary", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_incidents_status_updated", "incidents", ["status", "updated_at"])
    op.create_index("ix_incidents_severity_created", "incidents", ["severity", "created_at"])

    op.create_table(
        "incident_detections",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_id", sa.Integer(), sa.ForeignKey("security_events.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("incident_id", "event_id", name="uq_incident_detection"),
    )
    op.create_index("ix_incident_detections_event", "incident_detections", ["event_id"])

    op.create_table(
        "incident_devices",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", sa.Integer(), sa.ForeignKey("devices.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("incident_id", "device_id", name="uq_incident_device"),
    )
    op.create_index("ix_incident_devices_device", "incident_devices", ["device_id"])

    op.create_table(
        "incident_timeline",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("details", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incident_timeline_incident_time", "incident_timeline", ["incident_id", "created_at"])

    op.create_table(
        "incident_evidence",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("incident_id", sa.Integer(), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("source_id", sa.Integer()),
        sa.Column("details", sa.Text(), nullable=False, server_default=""),
        sa.Column("observed_at", sa.DateTime(timezone=True)),
        sa.Column("added_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("incident_id", "source_type", "source_id", name="uq_incident_evidence_ref"),
    )
    op.create_index("ix_incident_evidence_incident_time", "incident_evidence", ["incident_id", "added_at"])

    op.create_table(
        "threat_indicators",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("indicator_type", sa.String(16), nullable=False),
        sa.Column("normalized_value", sa.String(512), nullable=False),
        sa.Column("category", sa.String(64), nullable=False, server_default="unclassified"),
        sa.Column("description", sa.String(1000), nullable=False, server_default=""),
        sa.Column("source", sa.String(255), nullable=False, server_default="analyst"),
        sa.Column("confidence", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("analyst_notes", sa.Text()),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.UniqueConstraint("indicator_type", "normalized_value", name="uq_threat_indicator_value"),
    )
    op.create_index("ix_threat_indicators_enabled_expiry", "threat_indicators", ["enabled", "expires_at"])

    op.create_table(
        "threat_matches",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("indicator_id", sa.Integer(), sa.ForeignKey("threat_indicators.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("packet_id", sa.Integer(), sa.ForeignKey("packet_metadata.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_id", sa.Integer(), sa.ForeignKey("security_events.id", ondelete="SET NULL")),
        sa.Column("matched_field", sa.String(24), nullable=False),
        sa.Column("matched_value", sa.String(512), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("indicator_id", "packet_id", "matched_field", name="uq_threat_match_packet_field"),
    )
    op.create_index("ix_threat_matches_indicator_time", "threat_matches", ["indicator_id", "observed_at"])

    op.create_table(
        "report_jobs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("report_type", sa.String(32), nullable=False),
        sa.Column("output_format", sa.String(8), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_type", sa.String(128)),
        sa.Column("filename", sa.String(128)),
        sa.Column("output", sa.Text()),
        sa.Column("error", sa.String(500)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
    )
    op.create_index("ix_report_jobs_created", "report_jobs", ["created_at"])

    op.create_table(
        "audit_records",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(128)),
        sa.Column("result", sa.String(16), nullable=False, server_default="success"),
        sa.Column("context", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_records_time", "audit_records", ["created_at"])
    op.create_index("ix_audit_records_resource", "audit_records", ["resource_type", "resource_id"])


def downgrade() -> None:
    raise RuntimeError("The SOC workspace migration contains analyst history and cannot be safely downgraded")
