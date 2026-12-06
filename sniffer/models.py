from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (
        Index("ix_devices_last_seen", "last_seen"),
        Index("ix_devices_interface_ip", "network_interface", "ip_address"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), index=True, nullable=True)
    ipv4_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    ipv6_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    network_interface: Mapped[str | None] = mapped_column(String(128), nullable=True)
    discovery_source: Mapped[str] = mapped_column(String(32), default="api_observation", nullable=False)
    observation_status: Mapped[str] = mapped_column(String(24), default="observed", nullable=False)
    trust_state: Mapped[str] = mapped_column(String(16), default="unclassified", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.25, nullable=False)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    trusted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

class DeviceHistory(Base):
    __tablename__ = "device_history"
    __table_args__ = (Index("ix_device_history_device_time", "device_id", "observed_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    ipv4_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    ipv6_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True)
    network_interface: Mapped[str | None] = mapped_column(String(128), nullable=True)
    discovery_source: Mapped[str] = mapped_column(String(32), nullable=False)
    observation_status: Mapped[str] = mapped_column(String(24), nullable=False)
    trust_state: Mapped[str] = mapped_column(String(16), nullable=False, default="unclassified")
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class PacketMetadata(Base):
    __tablename__ = "packet_metadata"
    __table_args__ = (Index("ix_packets_observed_at", "observed_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(12), index=True)
    packet_length: Mapped[int] = mapped_column(Integer)
    tcp_flags: Mapped[str | None] = mapped_column(String(16), nullable=True)
    source_mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    dns_query_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dns_label_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dns_max_label_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    interface: Mapped[str | None] = mapped_column(String(128), nullable=True)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (Index("ix_events_created_at", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    description: Mapped[str] = mapped_column(Text)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(12), nullable=True)
    evidence: Mapped[str] = mapped_column(Text, default="")
    evidence_fields: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    threshold: Mapped[int] = mapped_column(Integer, nullable=False)
    window_seconds: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="medium", nullable=False)
    cooldown_seconds: Mapped[float] = mapped_column(Float, default=30, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

class DetectionExclusion(Base):
    __tablename__ = "detection_exclusions"
    __table_args__ = (Index("ix_exclusions_source_expiry", "source_ip", "expires_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

class SuppressionAudit(Base):
    __tablename__ = "suppression_audit"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(128), nullable=False)
    details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
