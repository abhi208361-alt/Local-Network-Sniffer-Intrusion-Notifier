from __future__ import annotations

import base64
import csv
from datetime import datetime, timedelta, timezone
import ipaddress
import io
import json
import math
import queue
import re
import threading
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import Integer, cast, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from .models import (
    AuditRecord,
    Device,
    DeviceHistory,
    DetectionRule,
    Incident,
    IncidentDetection,
    IncidentDevice,
    IncidentEvidence,
    IncidentTimeline,
    PacketMetadata,
    ReportJob,
    SecurityEvent,
    ThreatIndicator,
    ThreatMatch,
    utc_now,
)


INCIDENT_STATUSES = {
    "NEW", "OPEN", "INVESTIGATING", "CONTAINMENT_RECOMMENDED", "RESOLVED", "CLOSED", "FALSE_POSITIVE",
}
INCIDENT_TRANSITIONS = {
    "NEW": {"OPEN", "INVESTIGATING", "FALSE_POSITIVE"},
    "OPEN": {"INVESTIGATING", "CONTAINMENT_RECOMMENDED", "RESOLVED", "FALSE_POSITIVE"},
    "INVESTIGATING": {"OPEN", "CONTAINMENT_RECOMMENDED", "RESOLVED", "FALSE_POSITIVE"},
    "CONTAINMENT_RECOMMENDED": {"INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"},
    "RESOLVED": {"CLOSED", "INVESTIGATING"},
    "CLOSED": {"OPEN"},
    "FALSE_POSITIVE": {"OPEN"},
}
REPORT_TYPES = {
    "network_summary", "device_inventory", "new_devices", "detection_summary", "critical_high",
    "incident_investigation", "threat_matches", "traffic_analytics", "analyst_activity", "system_health",
}
REPORT_FORMATS = {"json", "csv", "pdf"}
SEVERITIES = {"informational", "low", "medium", "high", "critical"}
MAX_REPORT_BYTES = 1_000_000
MAX_REPORT_ROWS = 1000


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _timestamp(value: datetime | None) -> str | None:
    return _utc(value).isoformat() if value is not None else None


def write_audit(
    session,
    action: str,
    resource_type: str,
    resource_id: int | str | None = None,
    context: dict | None = None,
    *,
    actor: str = "local-user",
    result: str = "success",
) -> AuditRecord:
    record = AuditRecord(
        actor=actor[:128],
        action=action[:64],
        resource_type=resource_type[:64],
        resource_id=str(resource_id)[:128] if resource_id is not None else None,
        result=result[:16],
        context=json.dumps(context or {}, separators=(",", ":"), default=str)[:4000],
        created_at=utc_now(),
    )
    session.add(record)
    return record


def persist_ioc_matches(session, packets: list[PacketMetadata], metadata_batch: list[dict]) -> list[SecurityEvent]:
    addresses = {
        str(address)
        for item in metadata_batch
        for address in (item.get("source_ip"), item.get("destination_ip"))
        if address
    }
    if not addresses:
        return []
    now = utc_now()
    indicators = session.scalars(
        select(ThreatIndicator).where(
            ThreatIndicator.indicator_type == "ip",
            ThreatIndicator.enabled.is_(True),
            ThreatIndicator.normalized_value.in_(addresses),
            or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at > now),
        )
    ).all()
    by_address: dict[str, list[ThreatIndicator]] = {}
    for indicator in indicators:
        by_address.setdefault(indicator.normalized_value, []).append(indicator)

    matches = []
    events = []
    for packet, metadata in zip(packets, metadata_batch, strict=True):
        for field, address in (("source_ip", metadata.get("source_ip")), ("destination_ip", metadata.get("destination_ip"))):
            if not address:
                continue
            for indicator in by_address.get(str(address), ()):
                event = SecurityEvent(
                    rule_id="threat_indicator_match",
                    category="threat_intelligence_match",
                    severity=indicator.severity,
                    description=f"Observed {field.replace('_', ' ')} matched a local indicator",
                    source_ip=metadata.get("source_ip"),
                    destination_ip=metadata.get("destination_ip"),
                    protocol=metadata.get("protocol"),
                    evidence=f"Matched {indicator.indicator_type} indicator from {indicator.source}",
                    evidence_fields=json.dumps({
                        "indicator_id": indicator.id,
                        "indicator_type": indicator.indicator_type,
                        "indicator": indicator.normalized_value,
                        "source": indicator.source,
                        "confidence": indicator.confidence,
                        "matched_field": field,
                    }, separators=(",", ":")),
                    risk_score=0,
                    risk_explanation="Threat indicator confidence is recorded separately from heuristic risk scoring",
                )
                match = ThreatMatch(
                    indicator_id=indicator.id,
                    packet_id=packet.id,
                    matched_field=field,
                    matched_value=str(address),
                    observed_at=packet.observed_at or now,
                )
                session.add_all([event, match])
                events.append(event)
                matches.append((match, event))
    if matches:
        session.flush()
        for match, event in matches:
            match.event_id = event.id
    return events


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=8000)
    severity: str = "medium"
    priority: str = "normal"
    event_ids: list[int] = Field(default_factory=list, max_length=100)
    device_ids: list[int] = Field(default_factory=list, max_length=100)


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    severity: str | None = None
    priority: str | None = None
    assigned_analyst: str | None = Field(default=None, max_length=128)
    resolution_summary: str | None = Field(default=None, max_length=8000)


class StatusUpdate(BaseModel):
    status: str


class IncidentNote(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


class AssociationInput(BaseModel):
    record_id: int = Field(ge=1)


class EvidenceInput(BaseModel):
    source_type: str
    source_id: int | None = Field(default=None, ge=1)
    details: str = Field(default="", max_length=2000)


class IndicatorCreate(BaseModel):
    indicator_type: str
    value: str = Field(min_length=1, max_length=512)
    category: str = Field(default="unclassified", max_length=64)
    description: str = Field(default="", max_length=1000)
    source: str = Field(default="analyst", min_length=1, max_length=255)
    confidence: int = Field(default=50, ge=0, le=100)
    severity: str = "medium"
    expires_at: datetime | None = None
    analyst_notes: str | None = Field(default=None, max_length=4000)


class IndicatorUpdate(BaseModel):
    category: str | None = Field(default=None, max_length=64)
    description: str | None = Field(default=None, max_length=1000)
    source: str | None = Field(default=None, min_length=1, max_length=255)
    confidence: int | None = Field(default=None, ge=0, le=100)
    severity: str | None = None
    expires_at: datetime | None = None
    analyst_notes: str | None = Field(default=None, max_length=4000)
    enabled: bool | None = None


class IndicatorImport(BaseModel):
    indicators: list[IndicatorCreate] = Field(min_length=1, max_length=500)


class ReportCreate(BaseModel):
    report_type: str
    output_format: str
    since: datetime = Field(default_factory=lambda: utc_now() - timedelta(days=1))
    until: datetime = Field(default_factory=utc_now)


def _normalize_indicator(indicator_type: str, value: str) -> tuple[str, str]:
    kind = indicator_type.strip().lower()
    raw = value.strip()
    if kind == "ip":
        try:
            return kind, str(ipaddress.ip_address(raw))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid IPv4 or IPv6 indicator") from exc
    if kind == "domain":
        try:
            candidate = raw.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise HTTPException(status_code=422, detail="Invalid domain indicator") from exc
        if len(candidate) > 253 or not candidate or _is_ip(candidate):
            raise HTTPException(status_code=422, detail="Invalid domain indicator")
        labels = candidate.split(".")
        if len(labels) < 2 or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            or re.fullmatch(r"[a-z0-9-]+", label) is None
            for label in labels
        ):
            raise HTTPException(status_code=422, detail="Invalid domain indicator")
        return kind, candidate
    if kind == "url":
        try:
            parsed = urlsplit(raw)
            host_value = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid URL indicator") from exc
        if parsed.scheme.lower() not in {"http", "https"} or not host_value or parsed.username or parsed.password:
            raise HTTPException(status_code=422, detail="URL indicators must be HTTP(S) URLs without credentials")
        try:
            host = str(ipaddress.ip_address(host_value))
        except ValueError:
            try:
                host = host_value.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise HTTPException(status_code=422, detail="Invalid URL hostname") from exc
            _normalize_indicator("domain", host)
        netloc = host
        if port is not None:
            if not 1 <= port <= 65535:
                raise HTTPException(status_code=422, detail="URL port is invalid")
            netloc = f"[{host}]" if ":" in host else host
            netloc += f":{port}"
        normalized = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
        if len(normalized) > 512:
            raise HTTPException(status_code=422, detail="URL indicator is too long")
        return kind, normalized
    if kind == "hash":
        candidate = raw.lower()
        if len(candidate) not in {32, 40, 64, 128} or re.fullmatch(r"[0-9a-f]+", candidate) is None:
            raise HTTPException(status_code=422, detail="Hash indicator must be MD5, SHA-1, SHA-256, or SHA-512 hex")
        return kind, candidate
    raise HTTPException(status_code=422, detail="Supported indicator types are ip, domain, url, and hash")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _indicator_data(row: ThreatIndicator) -> dict:
    return {
        "id": row.id,
        "indicator_type": row.indicator_type,
        "value": row.normalized_value,
        "category": row.category,
        "description": row.description,
        "source": row.source,
        "confidence": row.confidence,
        "severity": row.severity,
        "first_seen": _timestamp(row.first_seen),
        "updated_at": _timestamp(row.updated_at),
        "expires_at": _timestamp(row.expires_at),
        "analyst_notes": row.analyst_notes,
        "enabled": row.enabled,
        "expired": row.expires_at is not None and _utc(row.expires_at) <= utc_now(),
    }


def _incident_data(session, row: Incident, *, detail: bool = False) -> dict:
    result = {
        "id": row.id,
        "title": row.title,
        "description": row.description,
        "severity": row.severity,
        "priority": row.priority,
        "status": row.status,
        "assigned_analyst": row.assigned_analyst,
        "resolution_summary": row.resolution_summary,
        "created_at": _timestamp(row.created_at),
        "updated_at": _timestamp(row.updated_at),
        "closed_at": _timestamp(row.closed_at),
    }
    if detail:
        result["event_ids"] = session.scalars(
            select(IncidentDetection.event_id).where(IncidentDetection.incident_id == row.id)
            .order_by(IncidentDetection.added_at)
        ).all()
        result["device_ids"] = session.scalars(
            select(IncidentDevice.device_id).where(IncidentDevice.incident_id == row.id)
            .order_by(IncidentDevice.added_at)
        ).all()
        result["evidence"] = [{
            "id": evidence.id,
            "source_type": evidence.source_type,
            "source_id": evidence.source_id,
            "details": evidence.details,
            "observed_at": _timestamp(evidence.observed_at),
            "added_at": _timestamp(evidence.added_at),
        } for evidence in session.scalars(
            select(IncidentEvidence).where(IncidentEvidence.incident_id == row.id)
            .order_by(IncidentEvidence.added_at)
        )]
        result["timeline"] = [{
            "id": entry.id,
            "actor": entry.actor,
            "action": entry.action,
            "details": json.loads(entry.details),
            "created_at": _timestamp(entry.created_at),
        } for entry in session.scalars(
            select(IncidentTimeline).where(IncidentTimeline.incident_id == row.id)
            .order_by(IncidentTimeline.created_at, IncidentTimeline.id)
        )]
    return result


def _timeline(session, incident_id: int, action: str, details: dict, actor: str = "local-user") -> None:
    session.add(IncidentTimeline(
        incident_id=incident_id,
        actor=actor,
        action=action,
        details=json.dumps(details, separators=(",", ":"), default=str),
        created_at=utc_now(),
    ))


def _validate_severity(severity: str) -> str:
    normalized = severity.lower()
    if normalized not in SEVERITIES:
        raise HTTPException(status_code=422, detail="Unsupported severity")
    return normalized


def _validate_priority(priority: str) -> str:
    normalized = priority.lower()
    if normalized not in {"low", "normal", "high", "urgent"}:
        raise HTTPException(status_code=422, detail="Unsupported incident priority")
    return normalized


def _minute_bucket(column, bucket_minutes: int):
    seconds = bucket_minutes * 60
    epoch_seconds = cast(func.strftime("%s", column), Integer)
    return func.datetime((epoch_seconds / seconds) * seconds, "unixepoch")


def _traffic_summary(session, since: datetime, until: datetime, bucket_minutes: int = 5) -> dict:
    packet_count, byte_count = session.execute(
        select(func.count(PacketMetadata.id), func.coalesce(func.sum(PacketMetadata.packet_length), 0))
        .where(PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until)
    ).one()
    bucket = _minute_bucket(PacketMetadata.observed_at, bucket_minutes)
    timeline_rows = session.execute(
        select(
            bucket.label("bucket"),
            func.count(PacketMetadata.id),
            func.coalesce(func.sum(PacketMetadata.packet_length), 0),
        )
        .where(PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until)
        .group_by(bucket)
        .order_by(bucket)
        .limit(2016)
    ).all()
    protocols = session.execute(
        select(
            PacketMetadata.protocol,
            func.count(PacketMetadata.id),
            func.coalesce(func.sum(PacketMetadata.packet_length), 0),
        )
        .where(PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until)
        .group_by(PacketMetadata.protocol)
        .order_by(func.count(PacketMetadata.id).desc())
        .limit(32)
    ).all()

    def top_ips(column):
        rows = session.execute(
            select(column, func.count(PacketMetadata.id), func.coalesce(func.sum(PacketMetadata.packet_length), 0))
            .where(PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until, column.is_not(None))
            .group_by(column)
            .order_by(func.count(PacketMetadata.id).desc())
            .limit(10)
        ).all()
        return [{"ip": ip, "packets": count, "bytes": size} for ip, count, size in rows]

    interfaces = session.execute(
        select(
            PacketMetadata.interface,
            func.count(PacketMetadata.id),
            func.coalesce(func.sum(PacketMetadata.packet_length), 0),
        )
        .where(PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until)
        .group_by(PacketMetadata.interface)
        .order_by(func.count(PacketMetadata.id).desc())
        .limit(32)
    ).all()
    return {
        "since": _timestamp(since),
        "until": _timestamp(until),
        "bucket_minutes": bucket_minutes,
        "total_packets": packet_count,
        "total_bytes": byte_count,
        "timeline": [
            {
                "timestamp": str(item[0]),
                "packets": item[1],
                "bytes": item[2],
                "packets_per_second": round(item[1] / (bucket_minutes * 60), 6),
                "bytes_per_second": round(item[2] / (bucket_minutes * 60), 3),
            }
            for item in timeline_rows if item[0] is not None
        ],
        "protocols": [
            {"protocol": protocol or "OTHER", "packets": count, "bytes": size}
            for protocol, count, size in protocols
        ],
        "top_sources": top_ips(PacketMetadata.source_ip),
        "top_destinations": top_ips(PacketMetadata.destination_ip),
        "interfaces": [
            {"interface": interface or "unknown", "packets": count, "bytes": size}
            for interface, count, size in interfaces
        ],
    }


def _incident_transition(row: Incident, target: str) -> None:
    target = target.upper()
    if target not in INCIDENT_STATUSES:
        raise HTTPException(status_code=422, detail="Unsupported incident status")
    if target == row.status:
        return
    if target not in INCIDENT_TRANSITIONS[row.status]:
        raise HTTPException(status_code=409, detail=f"Invalid incident transition: {row.status} -> {target}")
    row.status = target
    row.updated_at = utc_now()
    row.closed_at = row.updated_at if target in {"CLOSED", "FALSE_POSITIVE"} else None


def create_soc_router(sessions: sessionmaker, state, report_worker) -> APIRouter:
    router = APIRouter(prefix="/api")

    @router.get("/soc/summary")
    def soc_summary(minutes: int = Query(1440, ge=15, le=10080)):
        now = utc_now()
        since = now - timedelta(minutes=minutes)
        with sessions() as session:
            total_events = session.scalar(select(func.count()).select_from(SecurityEvent)) or 0
            active = session.scalar(
                select(func.count()).select_from(SecurityEvent)
                .where(SecurityEvent.acknowledged.is_(False), SecurityEvent.false_positive.is_(False))
            ) or 0
            critical = session.scalar(
                select(func.count()).select_from(SecurityEvent)
                .where(SecurityEvent.severity == "critical", SecurityEvent.acknowledged.is_(False),
                       SecurityEvent.false_positive.is_(False))
            ) or 0
            high = session.scalar(
                select(func.count()).select_from(SecurityEvent)
                .where(SecurityEvent.severity == "high", SecurityEvent.acknowledged.is_(False),
                       SecurityEvent.false_positive.is_(False))
            ) or 0
            total_devices = session.scalar(select(func.count()).select_from(Device)) or 0
            new_devices = session.scalar(
                select(func.count()).select_from(Device).where(Device.first_seen >= since)
            ) or 0
            trusted = session.scalar(
                select(func.count()).select_from(Device).where(Device.trust_state == "trusted")
            ) or 0
            unclassified = session.scalar(
                select(func.count()).select_from(Device).where(Device.trust_state == "unclassified")
            ) or 0
            enabled_rules = session.scalar(
                select(func.count()).select_from(DetectionRule).where(DetectionRule.enabled.is_(True))
            ) or 0
            packet_count, byte_count = session.execute(
                select(func.count(PacketMetadata.id), func.coalesce(func.sum(PacketMetadata.packet_length), 0))
                .where(PacketMetadata.observed_at >= since)
            ).one()
            severity_rows = session.execute(
                select(SecurityEvent.severity, func.count())
                .where(SecurityEvent.created_at >= since)
                .group_by(SecurityEvent.severity)
            ).all()
            recent_events = session.scalars(
                select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(12)
            ).all()
        return {
            "generated_at": _timestamp(now),
            "window_minutes": minutes,
            "kpis": {
                "observed_events": total_events,
                "active_detections": active,
                "critical_detections": critical,
                "high_detections": high,
                "observed_devices": total_devices,
                "new_devices": new_devices,
                "trusted_devices": trusted,
                "unclassified_devices": unclassified,
                "enabled_rules": enabled_rules,
                "traffic_packets": packet_count,
                "traffic_bytes": byte_count,
            },
            "capture": {
                "running": state.capture.running,
                "interface": state.capture.interface,
                "error_count": state.capture.error_count,
                "dropped_packets": state.capture.dropped_packets,
            },
            "persistence": {
                "queue_depth": state.persistence.queue_depth,
                "queue_capacity": state.persistence.capacity,
                "dropped_packets": state.persistence.dropped,
                "failed_writes": state.persistence.failed,
            },
            "severity_distribution": [{"severity": key, "count": count} for key, count in severity_rows],
            "recent_events": [state.event_data(event) for event in recent_events],
        }

    @router.get("/analytics/traffic")
    def traffic_analytics(
        minutes: int = Query(60, ge=15, le=10080),
        bucket_minutes: int = Query(5, ge=1, le=1440),
        since: datetime | None = None,
        until: datetime | None = None,
    ):
        now = utc_now()
        if bucket_minutes not in {1, 5, 15, 60, 1440}:
            raise HTTPException(status_code=422, detail="bucket_minutes must be one of 1, 5, 15, 60, or 1440")
        if (since is None) != (until is None):
            raise HTTPException(status_code=422, detail="since and until must be provided together")
        if since is None:
            end = now
            start = end - timedelta(minutes=minutes)
        else:
            start, end = _utc(since), _utc(until)
            if start >= end or end > now + timedelta(minutes=1):
                raise HTTPException(status_code=422, detail="Invalid analytics time range")
            if end - start > timedelta(days=7):
                raise HTTPException(status_code=422, detail="Analytics time range cannot exceed seven days")
        range_minutes = (end - start).total_seconds() / 60
        if math.ceil(range_minutes / bucket_minutes) > 2016:
            raise HTTPException(status_code=422, detail="The selected range produces too many timeline buckets")
        with sessions() as session:
            return _traffic_summary(session, start, end, bucket_minutes)

    @router.get("/analytics/protocols")
    def protocol_distribution(minutes: int = Query(60, ge=15, le=10080)):
        now = utc_now()
        with sessions() as session:
            return {"minutes": minutes, "protocols": _traffic_summary(
                session, now - timedelta(minutes=minutes), now, 60,
            )["protocols"]}

    @router.get("/analytics/sources")
    def top_sources(minutes: int = Query(60, ge=15, le=10080)):
        now = utc_now()
        with sessions() as session:
            return {"minutes": minutes, "sources": _traffic_summary(
                session, now - timedelta(minutes=minutes), now, 60,
            )["top_sources"]}

    @router.get("/analytics/destinations")
    def top_destinations(minutes: int = Query(60, ge=15, le=10080)):
        now = utc_now()
        with sessions() as session:
            return {"minutes": minutes, "destinations": _traffic_summary(
                session, now - timedelta(minutes=minutes), now, 60,
            )["top_destinations"]}

    @router.get("/analytics/interfaces")
    def interface_traffic(minutes: int = Query(60, ge=15, le=10080)):
        now = utc_now()
        with sessions() as session:
            return {"minutes": minutes, "interfaces": _traffic_summary(
                session, now - timedelta(minutes=minutes), now, 60,
            )["interfaces"]}

    @router.get("/analytics/profiles")
    def behavior_profiles(
        hours: int = Query(24, ge=1, le=168),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ):
        since = utc_now() - timedelta(hours=hours)
        with sessions() as session:
            rows = session.execute(
                select(
                    PacketMetadata.source_ip,
                    func.count(PacketMetadata.id),
                    func.coalesce(func.sum(PacketMetadata.packet_length), 0),
                    func.min(PacketMetadata.observed_at),
                    func.max(PacketMetadata.observed_at),
                )
                .where(PacketMetadata.source_ip.is_not(None), PacketMetadata.observed_at >= since)
                .group_by(PacketMetadata.source_ip)
                .order_by(func.count(PacketMetadata.id).desc())
                .offset(offset)
                .limit(limit)
            ).all()
            sources = [row[0] for row in rows]
            protocol_rows = session.execute(
                select(PacketMetadata.source_ip, PacketMetadata.protocol, func.count())
                .where(PacketMetadata.source_ip.in_(sources), PacketMetadata.observed_at >= since)
                .group_by(PacketMetadata.source_ip, PacketMetadata.protocol)
                .order_by(func.count().desc())
            ).all() if sources else []
            port_rows = session.execute(
                select(PacketMetadata.source_ip, PacketMetadata.destination_port, func.count())
                .where(
                    PacketMetadata.source_ip.in_(sources),
                    PacketMetadata.destination_port.is_not(None),
                    PacketMetadata.observed_at >= since,
                )
                .group_by(PacketMetadata.source_ip, PacketMetadata.destination_port)
                .order_by(func.count().desc())
            ).all() if sources else []
            detection_rows = session.execute(
                select(SecurityEvent.source_ip, func.count())
                .where(SecurityEvent.source_ip.in_(sources), SecurityEvent.created_at >= since)
                .group_by(SecurityEvent.source_ip)
            ).all() if sources else []
            protocols_by_source: dict[str, list[dict]] = {}
            for source, protocol, total in protocol_rows:
                values = protocols_by_source.setdefault(source, [])
                if len(values) < 8:
                    values.append({"protocol": protocol or "OTHER", "packets": total})
            ports_by_source: dict[str, list[dict]] = {}
            for source, port, total in port_rows:
                values = ports_by_source.setdefault(source, [])
                if len(values) < 8:
                    values.append({"port": port, "packets": total})
            detections_by_source = dict(detection_rows)
            results = []
            for source_ip, count, byte_count, first_seen, last_seen in rows:
                results.append({
                    "source_ip": source_ip,
                    "window_hours": hours,
                    "packets": count,
                    "bytes": byte_count,
                    "average_packets_per_second": round(count / (hours * 3600), 6),
                    "first_observed": _timestamp(first_seen),
                    "last_observed": _timestamp(last_seen),
                    "common_protocols": protocols_by_source.get(source_ip, []),
                    "common_destination_ports": ports_by_source.get(source_ip, []),
                    "detection_count": detections_by_source.get(source_ip, 0),
                    "identity_confidence": "address-based; not a user identity",
                })
        return {"hours": hours, "limit": limit, "offset": offset, "profiles": results}

    @router.get("/analytics/devices/{device_id}/traffic")
    @router.get("/analytics/devices/{device_id}")
    def device_behavior(device_id: int, hours: int = Query(24, ge=1, le=168)):
        now = utc_now()
        current_start = now - timedelta(hours=hours)
        baseline_start = current_start - timedelta(hours=hours)
        with sessions() as session:
            device = session.get(Device, device_id)
            if device is None:
                raise HTTPException(status_code=404, detail="Device not found")
            addresses = [item for item in {device.ip_address, device.ipv4_address, device.ipv6_address} if item]
            if not addresses:
                return {"device_id": device_id, "hours": hours, "current": {"packets": 0, "bytes": 0},
                        "baseline": {"packets": 0, "bytes": 0}, "indicators": []}
            current_packets, current_bytes = session.execute(
                select(func.count(), func.coalesce(func.sum(PacketMetadata.packet_length), 0))
                .where(PacketMetadata.source_ip.in_(addresses), PacketMetadata.observed_at >= current_start)
            ).one()
            baseline_packets, baseline_bytes = session.execute(
                select(func.count(), func.coalesce(func.sum(PacketMetadata.packet_length), 0))
                .where(
                    PacketMetadata.source_ip.in_(addresses),
                    PacketMetadata.observed_at >= baseline_start,
                    PacketMetadata.observed_at < current_start,
                )
            ).one()
            current_destinations = set(session.scalars(
                select(PacketMetadata.destination_ip).where(
                    PacketMetadata.source_ip.in_(addresses),
                    PacketMetadata.destination_ip.is_not(None),
                    PacketMetadata.observed_at >= current_start,
                ).group_by(PacketMetadata.destination_ip)
                .having(func.count(PacketMetadata.id) >= 5).limit(500)
            ).all())
            baseline_destinations = set(session.scalars(
                select(PacketMetadata.destination_ip).where(
                    PacketMetadata.source_ip.in_(addresses),
                    PacketMetadata.destination_ip.is_not(None),
                    PacketMetadata.observed_at >= baseline_start,
                    PacketMetadata.observed_at < current_start,
                ).group_by(PacketMetadata.destination_ip).limit(500)
            ).all())
            indicators = []
            if current_packets >= max(20, baseline_packets * 3) and current_packets > baseline_packets:
                indicators.append({
                    "indicator": "traffic_volume_increase",
                    "baseline_packets": baseline_packets,
                    "current_packets": current_packets,
                    "threshold_ratio": 3,
                    "reason": "Current window packet count is at least three times baseline and exceeds 20 packets.",
                    "severity": "medium",
                })
            novel = sorted(current_destinations - baseline_destinations)
            if novel:
                indicators.append({
                    "indicator": "new_destinations",
                    "baseline_destinations": len(baseline_destinations),
                    "current_destinations": len(current_destinations),
                    "examples": novel[:10],
                    "reason": "Destinations in the current window were not present in the immediately preceding equal-length window.",
                    "severity": "low",
                })
        return {
            "device_id": device_id,
            "addresses": addresses,
            "hours": hours,
            "current": {"packets": current_packets, "bytes": current_bytes, "since": _timestamp(current_start)},
            "baseline": {"packets": baseline_packets, "bytes": baseline_bytes, "since": _timestamp(baseline_start)},
            "indicators": indicators,
            "disclaimer": "Passive indicators are explainable comparisons, not proof of compromise or identity.",
        }

    @router.post("/incidents", status_code=201)
    def create_incident(payload: IncidentCreate):
        title = payload.title.strip()
        if not title:
            raise HTTPException(status_code=422, detail="Incident title must not be blank")
        severity = _validate_severity(payload.severity)
        priority = _validate_priority(payload.priority)
        event_ids = list(dict.fromkeys(payload.event_ids))
        device_ids = list(dict.fromkeys(payload.device_ids))
        now = utc_now()
        with sessions() as session:
            if event_ids:
                found = set(session.scalars(select(SecurityEvent.id).where(SecurityEvent.id.in_(event_ids))).all())
                if found != set(event_ids):
                    raise HTTPException(status_code=422, detail="One or more detection events do not exist")
            if device_ids:
                found = set(session.scalars(select(Device.id).where(Device.id.in_(device_ids))).all())
                if found != set(device_ids):
                    raise HTTPException(status_code=422, detail="One or more devices do not exist")
            row = Incident(
                title=title,
                description=payload.description.strip(),
                severity=severity,
                priority=priority,
                status="NEW",
                created_at=now,
                updated_at=now,
            )
            session.add(row)
            session.flush()
            session.add_all([IncidentDetection(incident_id=row.id, event_id=event_id) for event_id in event_ids])
            session.add_all([IncidentDevice(incident_id=row.id, device_id=device_id) for device_id in device_ids])
            _timeline(session, row.id, "incident_created", {"status": "NEW", "event_ids": event_ids, "device_ids": device_ids})
            write_audit(session, "incident_created", "incident", row.id, {"event_count": len(event_ids), "device_count": len(device_ids)})
            session.commit()
            session.refresh(row)
            return _incident_data(session, row, detail=True)

    @router.get("/incidents")
    def list_incidents(
        status: str | None = Query(default=None, max_length=32),
        severity: str | None = Query(default=None, max_length=16),
        assigned_analyst: str | None = Query(default=None, max_length=128),
        source_ip: str | None = Query(default=None, max_length=45),
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ):
        statement = select(Incident)
        if status:
            normalized = status.upper()
            if normalized not in INCIDENT_STATUSES:
                raise HTTPException(status_code=422, detail="Unsupported incident status")
            statement = statement.where(Incident.status == normalized)
        if severity:
            statement = statement.where(Incident.severity == _validate_severity(severity))
        if assigned_analyst:
            statement = statement.where(Incident.assigned_analyst == assigned_analyst)
        if since:
            statement = statement.where(Incident.created_at >= _utc(since))
        if until:
            statement = statement.where(Incident.created_at <= _utc(until))
        if since and until and _utc(since) > _utc(until):
            raise HTTPException(status_code=422, detail="since must be earlier than until")
        if source_ip:
            try:
                normalized_ip = str(ipaddress.ip_address(source_ip))
            except ValueError as exc:
                raise HTTPException(status_code=422, detail="Invalid source IP") from exc
            event_incidents = select(IncidentDetection.incident_id).join(
                SecurityEvent, SecurityEvent.id == IncidentDetection.event_id
            ).where(SecurityEvent.source_ip == normalized_ip)
            statement = statement.where(Incident.id.in_(event_incidents))
        statement = statement.order_by(Incident.updated_at.desc()).offset(offset).limit(limit)
        with sessions() as session:
            return [_incident_data(session, row) for row in session.scalars(statement)]

    @router.get("/incidents/{incident_id}")
    def get_incident(incident_id: int):
        with sessions() as session:
            row = session.get(Incident, incident_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            data = _incident_data(session, row, detail=True)
            event_ids = data["event_ids"]
            data["detections"] = [state.event_data(event) for event in session.scalars(
                select(SecurityEvent).where(SecurityEvent.id.in_(event_ids)).order_by(SecurityEvent.created_at.desc())
            )] if event_ids else []
            return data

    @router.patch("/incidents/{incident_id}")
    def update_incident(incident_id: int, payload: IncidentUpdate):
        updates = payload.model_dump(exclude_unset=True)
        if not updates:
            raise HTTPException(status_code=422, detail="At least one incident field must be provided")
        if "severity" in updates and updates["severity"] is not None:
            updates["severity"] = _validate_severity(updates["severity"])
        if "priority" in updates and updates["priority"] is not None:
            updates["priority"] = _validate_priority(updates["priority"])
        with sessions() as session:
            row = session.get(Incident, incident_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            changes = {}
            for key, value in updates.items():
                if value is not None and key in {"title", "assigned_analyst"}:
                    value = value.strip()
                    if not value:
                        raise HTTPException(status_code=422, detail=f"{key} must not be blank")
                if getattr(row, key) != value:
                    changes[key] = {"from": getattr(row, key), "to": value}
                    setattr(row, key, value)
            if changes:
                row.updated_at = utc_now()
                _timeline(session, row.id, "incident_updated", changes)
                write_audit(session, "incident_updated", "incident", row.id, changes)
            session.commit()
            session.refresh(row)
            return _incident_data(session, row, detail=True)

    @router.post("/incidents/{incident_id}/status")
    def change_incident_status(incident_id: int, payload: StatusUpdate):
        target = payload.status.strip().upper()
        with sessions() as session:
            row = session.get(Incident, incident_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            previous = row.status
            _incident_transition(row, target)
            if previous != row.status:
                _timeline(session, row.id, "status_changed", {"from": previous, "to": row.status})
                write_audit(session, "incident_status_changed", "incident", row.id, {"from": previous, "to": row.status})
            session.commit()
            session.refresh(row)
            return _incident_data(session, row)

    @router.post("/incidents/{incident_id}/events", status_code=201)
    def add_incident_event(incident_id: int, payload: AssociationInput):
        with sessions() as session:
            row = session.get(Incident, incident_id)
            event = session.get(SecurityEvent, payload.record_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            if event is None:
                raise HTTPException(status_code=404, detail="Detection event not found")
            existing = session.scalar(select(IncidentDetection.id).where(
                IncidentDetection.incident_id == incident_id,
                IncidentDetection.event_id == event.id,
            ))
            if existing:
                raise HTTPException(status_code=409, detail="Detection is already associated")
            session.add(IncidentDetection(incident_id=incident_id, event_id=event.id))
            row.updated_at = utc_now()
            _timeline(session, row.id, "detection_associated", {"event_id": event.id})
            write_audit(session, "incident_detection_associated", "incident", row.id, {"event_id": event.id})
            session.commit()
            return {"incident_id": incident_id, "event_id": event.id, "associated": True}

    @router.post("/incidents/{incident_id}/devices", status_code=201)
    def add_incident_device(incident_id: int, payload: AssociationInput):
        with sessions() as session:
            row = session.get(Incident, incident_id)
            device = session.get(Device, payload.record_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            if device is None:
                raise HTTPException(status_code=404, detail="Device not found")
            existing = session.scalar(select(IncidentDevice.id).where(
                IncidentDevice.incident_id == incident_id,
                IncidentDevice.device_id == device.id,
            ))
            if existing:
                raise HTTPException(status_code=409, detail="Device is already associated")
            session.add(IncidentDevice(incident_id=incident_id, device_id=device.id))
            row.updated_at = utc_now()
            _timeline(session, row.id, "device_associated", {"device_id": device.id})
            write_audit(session, "incident_device_associated", "incident", row.id, {"device_id": device.id})
            session.commit()
            return {"incident_id": incident_id, "device_id": device.id, "associated": True}

    @router.post("/incidents/{incident_id}/notes", status_code=201)
    def add_incident_note(incident_id: int, payload: IncidentNote):
        note = payload.note.strip()
        if not note:
            raise HTTPException(status_code=422, detail="Note must not be blank")
        with sessions() as session:
            row = session.get(Incident, incident_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            now = utc_now()
            _timeline(session, row.id, "analyst_note_added", {"note": note})
            session.add(IncidentEvidence(
                incident_id=row.id,
                source_type="analyst_note",
                source_id=None,
                details=note,
                observed_at=now,
                added_at=now,
            ))
            row.updated_at = now
            write_audit(session, "incident_note_added", "incident", row.id)
            session.commit()
            return {"incident_id": row.id, "added": True, "created_at": _timestamp(now)}

    @router.post("/incidents/{incident_id}/evidence", status_code=201)
    def add_incident_evidence(incident_id: int, payload: EvidenceInput):
        source_type = payload.source_type.strip().lower()
        if source_type not in {"event", "device_history", "packet", "threat_match"}:
            raise HTTPException(status_code=422, detail="Unsupported evidence source type")
        if payload.source_id is None:
            raise HTTPException(status_code=422, detail="source_id is required for this evidence type")
        models = {
            "event": (SecurityEvent, SecurityEvent.created_at),
            "device_history": (DeviceHistory, DeviceHistory.observed_at),
            "packet": (PacketMetadata, PacketMetadata.observed_at),
            "threat_match": (ThreatMatch, ThreatMatch.observed_at),
        }
        model, time_column = models[source_type]
        with sessions() as session:
            row = session.get(Incident, incident_id)
            record = session.get(model, payload.source_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            if record is None:
                raise HTTPException(status_code=404, detail="Evidence source record not found")
            existing = session.scalar(select(IncidentEvidence.id).where(
                IncidentEvidence.incident_id == incident_id,
                IncidentEvidence.source_type == source_type,
                IncidentEvidence.source_id == payload.source_id,
            ))
            if existing:
                raise HTTPException(status_code=409, detail="Evidence is already associated")
            evidence = IncidentEvidence(
                incident_id=incident_id,
                source_type=source_type,
                source_id=payload.source_id,
                details=payload.details.strip(),
                observed_at=getattr(record, time_column.key),
                added_at=utc_now(),
            )
            session.add(evidence)
            row.updated_at = utc_now()
            _timeline(session, row.id, "evidence_added", {"source_type": source_type, "source_id": payload.source_id})
            write_audit(session, "incident_evidence_added", "incident", row.id, {
                "source_type": source_type, "source_id": payload.source_id,
            })
            session.commit()
            session.refresh(evidence)
            return {
                "id": evidence.id,
                "source_type": evidence.source_type,
                "source_id": evidence.source_id,
                "details": evidence.details,
                "observed_at": _timestamp(evidence.observed_at),
                "added_at": _timestamp(evidence.added_at),
            }

    @router.get("/incidents/{incident_id}/timeline")
    def incident_timeline(
        incident_id: int,
        limit: int = Query(200, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ):
        with sessions() as session:
            if session.get(Incident, incident_id) is None:
                raise HTTPException(status_code=404, detail="Incident not found")
            entries = session.scalars(
                select(IncidentTimeline).where(IncidentTimeline.incident_id == incident_id)
                .order_by(IncidentTimeline.created_at, IncidentTimeline.id)
                .offset(offset).limit(limit)
            )
            return [{
                "id": row.id,
                "actor": row.actor,
                "action": row.action,
                "details": json.loads(row.details),
                "created_at": _timestamp(row.created_at),
            } for row in entries]

    @router.post("/threat-indicators", status_code=201)
    def create_indicator(payload: IndicatorCreate):
        kind, normalized = _normalize_indicator(payload.indicator_type, payload.value)
        severity = _validate_severity(payload.severity)
        expiration = _utc(payload.expires_at) if payload.expires_at else None
        if expiration and expiration <= utc_now():
            raise HTTPException(status_code=422, detail="expires_at must be in the future")
        now = utc_now()
        with sessions() as session:
            indicator = ThreatIndicator(
                indicator_type=kind,
                normalized_value=normalized,
                category=payload.category.strip().lower() or "unclassified",
                description=payload.description.strip(),
                source=payload.source.strip(),
                confidence=payload.confidence,
                severity=severity,
                first_seen=now,
                updated_at=now,
                expires_at=expiration,
                analyst_notes=payload.analyst_notes,
                enabled=True,
            )
            session.add(indicator)
            try:
                session.flush()
            except IntegrityError as exc:
                session.rollback()
                raise HTTPException(status_code=409, detail="Indicator already exists") from exc
            write_audit(session, "indicator_created", "threat_indicator", indicator.id, {
                "indicator_type": kind, "value": normalized, "source": indicator.source,
            })
            session.commit()
            session.refresh(indicator)
            return _indicator_data(indicator)

    @router.get("/threat-indicators")
    def list_indicators(
        q: str | None = Query(default=None, max_length=255),
        indicator_type: str | None = Query(default=None, max_length=16),
        enabled: bool | None = None,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ):
        statement = select(ThreatIndicator)
        if q:
            statement = statement.where(
                ThreatIndicator.normalized_value.ilike(f"%{q.strip()}%")
                | ThreatIndicator.description.ilike(f"%{q.strip()}%")
            )
        if indicator_type:
            if indicator_type not in {"ip", "domain", "url", "hash"}:
                raise HTTPException(status_code=422, detail="Unsupported indicator type")
            statement = statement.where(ThreatIndicator.indicator_type == indicator_type)
        if enabled is not None:
            statement = statement.where(ThreatIndicator.enabled == enabled)
        statement = statement.order_by(ThreatIndicator.updated_at.desc()).offset(offset).limit(limit)
        with sessions() as session:
            return [_indicator_data(row) for row in session.scalars(statement)]

    @router.post("/threat-indicators/import", status_code=201)
    def import_indicators(payload: IndicatorImport):
        prepared = []
        for item in payload.indicators:
            kind, normalized = _normalize_indicator(item.indicator_type, item.value)
            expiration = _utc(item.expires_at) if item.expires_at else None
            if expiration and expiration <= utc_now():
                raise HTTPException(status_code=422, detail="Imported expires_at values must be in the future")
            prepared.append((item, kind, normalized, expiration, _validate_severity(item.severity)))
        created = []
        skipped = 0
        now = utc_now()
        with sessions() as session:
            for item, kind, normalized, expiration, severity in prepared:
                exists = session.scalar(select(ThreatIndicator.id).where(
                    ThreatIndicator.indicator_type == kind,
                    ThreatIndicator.normalized_value == normalized,
                ))
                if exists:
                    skipped += 1
                    continue
                row = ThreatIndicator(
                    indicator_type=kind,
                    normalized_value=normalized,
                    category=item.category.strip().lower() or "unclassified",
                    description=item.description.strip(),
                    source=item.source.strip(),
                    confidence=item.confidence,
                    severity=severity,
                    first_seen=now,
                    updated_at=now,
                    expires_at=expiration,
                    analyst_notes=item.analyst_notes,
                    enabled=True,
                )
                session.add(row)
                session.flush()
                created.append(row.id)
            write_audit(session, "indicators_imported", "threat_indicator", context={
                "created_count": len(created), "duplicate_count": skipped,
            })
            session.commit()
        return {"created": created, "created_count": len(created), "duplicate_count": skipped}

    @router.get("/threat-indicators/export")
    def export_indicators(output_format: str = Query("json", alias="format", pattern="^(json|csv)$")):
        with sessions() as session:
            rows = session.scalars(select(ThreatIndicator).order_by(ThreatIndicator.id).limit(5000)).all()
            indicators = [_indicator_data(row) for row in rows]
            write_audit(session, "indicators_exported", "threat_indicator", context={
                "count": len(indicators), "format": output_format,
            })
            session.commit()
        if output_format == "csv":
            content = _render_csv(indicators)
            return Response(content, media_type="text/csv; charset=utf-8", headers={
                "Content-Disposition": 'attachment; filename="threat-indicators.csv"',
            })
        return Response(_render_json({"indicators": indicators}), media_type="application/json", headers={
            "Content-Disposition": 'attachment; filename="threat-indicators.json"',
        })

    @router.get("/threat-indicators/{indicator_id}")
    def get_indicator(indicator_id: int):
        with sessions() as session:
            row = session.get(ThreatIndicator, indicator_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Indicator not found")
            data = _indicator_data(row)
            data["matches"] = session.scalar(
                select(func.count()).select_from(ThreatMatch).where(ThreatMatch.indicator_id == row.id)
            ) or 0
            return data

    @router.patch("/threat-indicators/{indicator_id}")
    def update_indicator(indicator_id: int, payload: IndicatorUpdate):
        updates = payload.model_dump(exclude_unset=True)
        if not updates:
            raise HTTPException(status_code=422, detail="At least one indicator field must be provided")
        if updates.get("severity") is not None:
            updates["severity"] = _validate_severity(updates["severity"])
        if updates.get("expires_at") is not None:
            updates["expires_at"] = _utc(updates["expires_at"])
            if updates["expires_at"] <= utc_now():
                raise HTTPException(status_code=422, detail="expires_at must be in the future")
        if updates.get("category") is not None:
            updates["category"] = updates["category"].strip().lower() or "unclassified"
        if updates.get("source") is not None:
            updates["source"] = updates["source"].strip()
        if updates.get("description") is not None:
            updates["description"] = updates["description"].strip()
        with sessions() as session:
            row = session.get(ThreatIndicator, indicator_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Indicator not found")
            changed = {}
            for key, value in updates.items():
                if getattr(row, key) != value:
                    changed[key] = {"from": getattr(row, key), "to": value}
                    setattr(row, key, value)
            if changed:
                row.updated_at = utc_now()
                write_audit(session, "indicator_updated", "threat_indicator", row.id, changed)
            session.commit()
            session.refresh(row)
            return _indicator_data(row)

    @router.delete("/threat-indicators/{indicator_id}")
    def disable_indicator(indicator_id: int):
        with sessions() as session:
            row = session.get(ThreatIndicator, indicator_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Indicator not found")
            row.enabled = False
            row.updated_at = utc_now()
            write_audit(session, "indicator_disabled", "threat_indicator", row.id, {
                "soft_delete": True, "matches_preserved": True,
            })
            session.commit()
            return {"id": row.id, "disabled": True, "historical_matches_preserved": True}

    @router.get("/threat-matches")
    def list_threat_matches(
        indicator_id: int | None = Query(default=None, ge=1),
        minutes: int = Query(10080, ge=15, le=10080),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ):
        statement = select(ThreatMatch, ThreatIndicator).join(
            ThreatIndicator, ThreatIndicator.id == ThreatMatch.indicator_id
        ).where(ThreatMatch.observed_at >= utc_now() - timedelta(minutes=minutes))
        if indicator_id is not None:
            statement = statement.where(ThreatMatch.indicator_id == indicator_id)
        statement = statement.order_by(ThreatMatch.observed_at.desc()).offset(offset).limit(limit)
        with sessions() as session:
            rows = session.execute(statement).all()
            return [{
                "id": match.id,
                "indicator": _indicator_data(indicator),
                "packet_id": match.packet_id,
                "event_id": match.event_id,
                "matched_field": match.matched_field,
                "matched_value": match.matched_value,
                "observed_at": _timestamp(match.observed_at),
            } for match, indicator in rows]

    @router.get("/audit")
    def list_audit(
        action: str | None = Query(default=None, max_length=64),
        resource_type: str | None = Query(default=None, max_length=64),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ):
        statement = select(AuditRecord)
        if action:
            statement = statement.where(AuditRecord.action == action)
        if resource_type:
            statement = statement.where(AuditRecord.resource_type == resource_type)
        statement = statement.order_by(AuditRecord.created_at.desc(), AuditRecord.id.desc()).offset(offset).limit(limit)
        with sessions() as session:
            return [{
                "id": row.id,
                "actor": row.actor,
                "action": row.action,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "result": row.result,
                "context": json.loads(row.context),
                "created_at": _timestamp(row.created_at),
            } for row in session.scalars(statement)]

    @router.delete("/audit/{record_id}")
    @router.patch("/audit/{record_id}")
    def reject_audit_mutation(record_id: int):
        raise HTTPException(status_code=405, detail="Audit history is append-only through the application API")

    @router.get("/security-posture")
    def security_posture():
        return {
            "generated_at": _timestamp(utc_now()),
            "certification": False,
            "controls": [
                {"id": "local-binding", "frameworks": ["NIST CSF 2.0", "OWASP ASVS"], "status": "implemented",
                 "description": "Default application launcher binds the API to loopback.", "evidence": "sniffer/__main__.py"},
                {"id": "capture-authorization", "frameworks": ["NIST CSF 2.0"], "status": "implemented",
                 "description": "Capture requires explicit authorization acknowledgement.", "evidence": "sniffer/capture.py"},
                {"id": "payload-minimization", "frameworks": ["NIST SP 800-92", "OWASP ASVS"], "status": "implemented",
                 "description": "Persistence retains packet metadata, not packet payloads or DNS names.", "evidence": "sniffer/capture.py"},
                {"id": "bounded-processing", "frameworks": ["NIST CSF 2.0"], "status": "implemented",
                 "description": "Capture, persistence, discovery, and notification handoffs are bounded.", "evidence": "sniffer/persistence.py"},
                {"id": "local-authentication", "frameworks": ["OWASP ASVS", "OWASP Top 10"], "status": "missing",
                 "description": "No user authentication or role-based authorization is implemented; keep services on loopback.", "evidence": "deployment configuration"},
                {"id": "external-feed-validation", "frameworks": ["NIST CSF 2.0"], "status": "partial",
                 "description": "IOC management is local-only; external feed synchronization is not implemented.", "evidence": "local threat indicator API"},
                {"id": "incident-response-workflow", "frameworks": ["NIST SP 800-61"], "status": "partial",
                 "description": "Analyst-managed incidents and timelines exist; organizational procedures are outside this application.", "evidence": "incident API"},
            ],
            "notice": "Control references are informative mappings only; this application is not certified or compliant by virtue of these features.",
        }

    @router.post("/reports", status_code=202)
    def create_report(payload: ReportCreate):
        if payload.report_type not in REPORT_TYPES:
            raise HTTPException(status_code=422, detail="Unsupported report type")
        if payload.output_format not in REPORT_FORMATS:
            raise HTTPException(status_code=422, detail="Supported report formats are json, csv, and pdf")
        since, until = _utc(payload.since), _utc(payload.until)
        if since >= until:
            raise HTTPException(status_code=422, detail="Report since must be earlier than until")
        if until - since > timedelta(days=365):
            raise HTTPException(status_code=422, detail="Report range cannot exceed 365 days")
        with sessions() as session:
            report = ReportJob(
                report_type=payload.report_type,
                output_format=payload.output_format,
                status="queued",
                since=since,
                until=until,
                created_at=utc_now(),
            )
            session.add(report)
            session.flush()
            write_audit(session, "report_requested", "report", report.id, {
                "report_type": report.report_type,
                "format": report.output_format,
                "since": _timestamp(since),
                "until": _timestamp(until),
            })
            session.commit()
            session.refresh(report)
            report_id = report.id
        if not report_worker.submit(report_id):
            with sessions() as session:
                report = session.get(ReportJob, report_id)
                report.status = "failed"
                report.error = "Report queue is full; retry after a running job completes"
                report.completed_at = utc_now()
                session.commit()
            raise HTTPException(status_code=503, detail="Report queue is full")
        return _report_data(report)

    @router.get("/reports")
    def list_reports(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        with sessions() as session:
            return [_report_data(row) for row in session.scalars(
                select(ReportJob).order_by(ReportJob.created_at.desc()).offset(offset).limit(limit)
            )]

    @router.get("/reports/{report_id}")
    def get_report(report_id: int):
        with sessions() as session:
            row = session.get(ReportJob, report_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Report not found")
            return _report_data(row)

    @router.get("/reports/{report_id}/download")
    def download_report(report_id: int):
        with sessions() as session:
            row = session.get(ReportJob, report_id)
            if row is None:
                raise HTTPException(status_code=404, detail="Report not found")
            if row.status != "completed" or row.output is None:
                raise HTTPException(status_code=409, detail=f"Report is {row.status}")
            output = row.output
            content_type = row.content_type or "application/octet-stream"
            filename = row.filename or f"report-{row.id}.{row.output_format}"
            if row.output_format == "pdf":
                body = base64.b64decode(output, validate=True)
            else:
                body = output.encode("utf-8")
            write_audit(session, "report_downloaded", "report", row.id, {"format": row.output_format})
            session.commit()
        return Response(
            content=body,
            media_type=content_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    return router


def _report_data(row: ReportJob) -> dict:
    return {
        "id": row.id,
        "report_type": row.report_type,
        "output_format": row.output_format,
        "status": row.status,
        "since": _timestamp(row.since),
        "until": _timestamp(row.until),
        "filename": row.filename,
        "error": row.error,
        "created_at": _timestamp(row.created_at),
        "completed_at": _timestamp(row.completed_at),
    }


def _report_records(session, report_type: str, since: datetime, until: datetime) -> list[dict]:
    if report_type == "network_summary":
        packets, byte_count = session.execute(
            select(func.count(), func.coalesce(func.sum(PacketMetadata.packet_length), 0))
            .where(PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until)
        ).one()
        protocols = session.execute(
            select(PacketMetadata.protocol, func.count(), func.coalesce(func.sum(PacketMetadata.packet_length), 0))
            .where(PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until)
            .group_by(PacketMetadata.protocol).limit(32)
        ).all()
        return [{"metric": "packets", "value": packets}, {"metric": "bytes", "value": byte_count}] + [
            {"metric": "protocol", "protocol": protocol or "OTHER", "packets": count, "bytes": size}
            for protocol, count, size in protocols
        ]
    if report_type in {"device_inventory", "new_devices"}:
        statement = select(Device).order_by(Device.last_seen.desc()).limit(MAX_REPORT_ROWS)
        if report_type == "new_devices":
            statement = statement.where(Device.first_seen >= since, Device.first_seen <= until)
        rows = session.scalars(statement).all()
        return [{
            "id": row.id, "ip_address": row.ip_address, "ipv4_address": row.ipv4_address,
            "ipv6_address": row.ipv6_address, "mac_address": row.mac_address,
            "interface": row.network_interface, "source": row.discovery_source,
            "trust_state": row.trust_state, "first_seen": _timestamp(row.first_seen),
            "last_seen": _timestamp(row.last_seen),
        } for row in rows]
    if report_type in {"detection_summary", "critical_high"}:
        statement = select(SecurityEvent).where(SecurityEvent.created_at >= since, SecurityEvent.created_at <= until)
        if report_type == "critical_high":
            statement = statement.where(SecurityEvent.severity.in_(("critical", "high")))
        rows = session.scalars(statement.order_by(SecurityEvent.created_at.desc()).limit(MAX_REPORT_ROWS)).all()
        return [{
            "id": row.id, "rule_id": row.rule_id, "category": row.category,
            "severity": row.severity, "description": row.description,
            "source_ip": row.source_ip, "destination_ip": row.destination_ip,
            "protocol": row.protocol, "evidence": row.evidence,
            "risk_score": row.risk_score, "created_at": _timestamp(row.created_at),
        } for row in rows]
    if report_type == "incident_investigation":
        rows = session.scalars(select(Incident).where(
            Incident.created_at >= since, Incident.created_at <= until,
        ).order_by(Incident.created_at.desc()).limit(MAX_REPORT_ROWS)).all()
        return [{
            "id": row.id, "title": row.title, "severity": row.severity, "priority": row.priority,
            "status": row.status, "assigned_analyst": row.assigned_analyst,
            "description": row.description, "resolution_summary": row.resolution_summary,
            "created_at": _timestamp(row.created_at), "closed_at": _timestamp(row.closed_at),
        } for row in rows]
    if report_type == "threat_matches":
        rows = session.execute(
            select(ThreatMatch, ThreatIndicator).join(
                ThreatIndicator, ThreatIndicator.id == ThreatMatch.indicator_id,
            ).where(ThreatMatch.observed_at >= since, ThreatMatch.observed_at <= until)
            .order_by(ThreatMatch.observed_at.desc()).limit(MAX_REPORT_ROWS)
        ).all()
        return [{
            "match_id": match.id, "indicator_id": indicator.id,
            "indicator_type": indicator.indicator_type, "indicator": indicator.normalized_value,
            "source": indicator.source, "confidence": indicator.confidence,
            "matched_field": match.matched_field, "matched_value": match.matched_value,
            "event_id": match.event_id, "observed_at": _timestamp(match.observed_at),
        } for match, indicator in rows]
    if report_type == "traffic_analytics":
        result = _traffic_summary(session, since, until, 60)
        return [{"section": "summary", "total_packets": result["total_packets"], "total_bytes": result["total_bytes"]}] + [
            {"section": "protocol", **item} for item in result["protocols"]
        ] + [{"section": "timeline", **item} for item in result["timeline"][:MAX_REPORT_ROWS - 40]]
    if report_type == "analyst_activity":
        rows = session.scalars(select(AuditRecord).where(
            AuditRecord.created_at >= since, AuditRecord.created_at <= until,
        ).order_by(AuditRecord.created_at.desc()).limit(MAX_REPORT_ROWS)).all()
        return [{
            "id": row.id, "actor": row.actor, "action": row.action,
            "resource_type": row.resource_type, "resource_id": row.resource_id,
            "result": row.result, "context": json.loads(row.context),
            "created_at": _timestamp(row.created_at),
        } for row in rows]
    if report_type == "system_health":
        packets = session.scalar(select(func.count()).select_from(PacketMetadata).where(
            PacketMetadata.observed_at >= since, PacketMetadata.observed_at <= until,
        )) or 0
        events = session.scalar(select(func.count()).select_from(SecurityEvent).where(
            SecurityEvent.created_at >= since, SecurityEvent.created_at <= until,
        )) or 0
        devices = session.scalar(select(func.count()).select_from(Device)) or 0
        return [{
            "snapshot": "database-backed",
            "packets_in_range": packets,
            "events_in_range": events,
            "device_inventory_records": devices,
            "report_queue_depth": 0,
            "note": "Capture and worker liveness require the live health endpoint; this is a historical database snapshot.",
        }]
    return []


def _safe_csv_value(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        value = json.dumps(value, separators=(",", ":"), ensure_ascii=True)
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@"}:
        return "'" + value
    return value


def _render_json(document: dict) -> bytes:
    return json.dumps(document, indent=2, ensure_ascii=True, default=str).encode("utf-8")


def _render_csv(records: list[dict]) -> bytes:
    fields = sorted({key for row in records for key in row})
    if not fields:
        fields = ["record"]
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore", lineterminator="\r\n")
    writer.writeheader()
    for row in records:
        writer.writerow({key: _safe_csv_value(value) for key, value in row.items()})
    return output.getvalue().encode("utf-8")


def _render_pdf(lines: list[str]) -> bytes:
    def escape(text: str) -> str:
        safe = text.encode("latin-1", "replace").decode("latin-1")
        return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    body = ["BT", "/F1 9 Tf", "48 760 Td", "12 TL"]
    for line in lines[:55]:
        body.append(f"({escape(line[:180])}) Tj")
        body.append("T*")
    body.append("ET")
    stream = "\n".join(body).encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    result = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for index, content in enumerate(objects, start=1):
        offsets.append(len(result))
        result.extend(f"{index} 0 obj\n".encode("ascii"))
        result.extend(content)
        result.extend(b"\nendobj\n")
    xref_offset = len(result)
    result.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    result.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        result.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    result.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(result)


class ReportWorker:
    def __init__(self, sessions: sessionmaker, queue_size: int = 8, max_bytes: int = MAX_REPORT_BYTES):
        self.sessions = sessions
        self._queue: queue.Queue[int] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.max_bytes = max_bytes
        self.failed = 0
        self.last_error: str | None = None

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    @property
    def running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, daemon=True, name="sniffer-report-worker")
            self._thread.start()

    def submit(self, report_id: int) -> bool:
        try:
            self._queue.put_nowait(report_id)
            return True
        except queue.Full:
            return False

    def stop(self, timeout: float = 15) -> bool:
        self._stop.set()
        with self._lock:
            thread = self._thread
        if thread:
            thread.join(timeout=max(timeout, 0))
        stopped = thread is None or not thread.is_alive()
        if stopped:
            with self._lock:
                if self._thread is thread:
                    self._thread = None
        return stopped

    def _run(self) -> None:
        self._recover_queued_jobs()
        while not self._stop.is_set() or not self._queue.empty():
            try:
                report_id = self._queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                self._generate(report_id)
            except Exception as exc:
                self.failed += 1
                self.last_error = str(exc)[:500] or exc.__class__.__name__
                self._mark_failed(report_id, exc)
            finally:
                self._queue.task_done()

    def _recover_queued_jobs(self) -> None:
        with self.sessions() as session:
            stale = session.scalars(select(ReportJob).where(ReportJob.status == "running")).all()
            for row in stale:
                row.status = "failed"
                row.error = "Worker stopped before report generation completed"
                row.completed_at = utc_now()
            queued = session.scalars(
                select(ReportJob.id).where(ReportJob.status == "queued")
                .order_by(ReportJob.created_at).limit(self._queue.maxsize + 1)
            ).all()
            for report_id in queued[:self._queue.maxsize]:
                self._queue.put_nowait(report_id)
            for report_id in queued[self._queue.maxsize:]:
                row = session.get(ReportJob, report_id)
                row.status = "failed"
                row.error = "Recovery queue capacity exceeded"
                row.completed_at = utc_now()
            session.commit()

    def _generate(self, report_id: int) -> None:
        with self.sessions() as session:
            row = session.get(ReportJob, report_id)
            if row is None or row.status != "queued":
                return
            row.status = "running"
            session.commit()
            report_type, output_format, since, until = row.report_type, row.output_format, _utc(row.since), _utc(row.until)
            records = _report_records(session, report_type, since, until)
            document = {
                "report_type": report_type,
                "generated_at": _timestamp(utc_now()),
                "period": {"since": _timestamp(since), "until": _timestamp(until)},
                "record_count": len(records),
                "records": records,
            }
            if output_format == "json":
                content = _render_json(document)
                content_type = "application/json"
            elif output_format == "csv":
                content = _render_csv(records)
                content_type = "text/csv; charset=utf-8"
            else:
                lines = [
                    f"Local Network Monitor - {report_type.replace('_', ' ').title()}",
                    f"Generated: {document['generated_at']}",
                    f"Period: {document['period']['since']} to {document['period']['until']}",
                    f"Records: {len(records)}",
                    "This report contains locally observed metadata and may be incomplete.",
                ]
                lines.extend(json.dumps(record, ensure_ascii=True, default=str) for record in records[:45])
                content = _render_pdf(lines)
                content_type = "application/pdf"
            if len(content) > self.max_bytes:
                raise ValueError(f"Generated report exceeds the {self.max_bytes}-byte limit")
            row = session.get(ReportJob, report_id)
            row.status = "completed"
            row.content_type = content_type
            row.filename = f"network-monitor-{report_type}-{report_id}.{output_format}"
            row.output = base64.b64encode(content).decode("ascii") if output_format == "pdf" else content.decode("utf-8")
            row.error = None
            row.completed_at = utc_now()
            write_audit(session, "report_generated", "report", row.id, {
                "report_type": report_type, "format": output_format, "record_count": len(records),
            })
            session.commit()

    def _mark_failed(self, report_id: int, error: Exception) -> None:
        try:
            with self.sessions() as session:
                row = session.get(ReportJob, report_id)
                if row is not None and row.status in {"queued", "running"}:
                    row.status = "failed"
                    row.error = str(error)[:500] or error.__class__.__name__
                    row.completed_at = utc_now()
                    session.commit()
        except Exception as persistence_error:
            self.last_error = f"{self.last_error}; could not persist report failure: {str(persistence_error)[:200]}"
