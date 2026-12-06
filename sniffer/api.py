from contextlib import asynccontextmanager
import asyncio
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import socket
from threading import Lock

import psutil
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from .capture import CaptureEngine
from .db import SessionLocal, cleanup_retention, run_migrations
from .detection import Detection, TrafficAnalyzer
from .discovery import DeviceDiscovery, DeviceObservation
from .models import (
    DetectionExclusion,
    DetectionRule,
    Device,
    DeviceHistory,
    PacketMetadata,
    SecurityEvent,
    SuppressionAudit,
    utc_now,
)
from .persistence import PersistenceQueue
from .soc import ReportWorker, create_soc_router, persist_ioc_matches, write_audit


@dataclass
class AlertSubscriber:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue
    pending: deque = field(default_factory=lambda: deque(maxlen=100))
    scheduled: bool = False


class DeviceInput(BaseModel):
    ip_address: str = Field(min_length=2, max_length=45)
    mac_address: str | None = Field(default=None, max_length=17)
    hostname: str | None = Field(default=None, max_length=255)


class DeviceNotes(BaseModel):
    notes: str = Field(max_length=4000)


class EventNotes(BaseModel):
    notes: str = Field(max_length=4000)


class FalsePositiveInput(BaseModel):
    false_positive: bool
    notes: str | None = Field(default=None, max_length=4000)


class CaptureRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=128)
    authorization_acknowledged: bool = False


class DetectionRuleUpdate(BaseModel):
    enabled: bool | None = None
    threshold: int | None = Field(default=None, ge=1, le=10_000_000)
    window_seconds: float | None = Field(default=None, ge=0.1, le=86400)
    severity: str | None = None
    cooldown_seconds: float | None = Field(default=None, ge=0, le=604800)


class ExclusionInput(BaseModel):
    source_ip: str = Field(min_length=2, max_length=45)
    rule_id: str | None = Field(default=None, max_length=64)
    duration_minutes: int = Field(ge=1, le=43200)
    reason: str = Field(min_length=1, max_length=500)


class AppState:
    MAX_ACTIVE_EXCLUSIONS = 4096

    def __init__(self, sessions: sessionmaker) -> None:
        self.sessions = sessions
        self.capture = CaptureEngine()
        self.analyzer = TrafficAnalyzer.from_environment()
        self.persistence = PersistenceQueue(process_batch=self._persist_batch)
        self.report_worker = ReportWorker(sessions)
        self._device_identity_lock = Lock()
        self.discovery = DeviceDiscovery(
            sessions,
            self._publish_persisted_event,
            identity_lock=self._device_identity_lock,
        )
        self._alert_lock = Lock()
        self._alert_subscribers: dict[tuple[asyncio.AbstractEventLoop, asyncio.Queue], AlertSubscriber] = {}
        self.notification_drops = 0
        self._exclusion_lock = Lock()
        self._exclusions: list[dict] = []
        self._retention_days = _retention_days()

    def start(self) -> None:
        self._load_rules()
        self._reload_exclusions()
        self.persistence.start()
        self.discovery.start()
        self.report_worker.start()

    def stop(self) -> None:
        errors = []
        try:
            self.capture.stop()
        except Exception as exc:
            errors.append(exc)
        for worker, label in (
            (self.persistence, "Persistence worker"),
            (self.discovery, "Device discovery worker"),
            (self.report_worker, "Report worker"),
        ):
            try:
                if not worker.stop():
                    errors.append(RuntimeError(f"{label} did not stop within its timeout"))
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise RuntimeError("; ".join(str(error) for error in errors)) from errors[0]

    def _load_rules(self) -> None:
        legacy_names = {
            "syn_rate": ("potential_flooding", "syn"),
            "tcp_port_scan": ("port_scan_indicator", "scan"),
            "repeated_connections": ("repeated_connection_attempts", "connections"),
            "udp_rate": ("udp_traffic_anomaly", "udp"),
            "icmp_rate": ("icmp_traffic_anomaly", "icmp"),
            "dns_metadata": ("suspicious_dns_pattern", "dns"),
            "source_traffic_spike": ("abnormal_packet_rate", "packet_rate"),
        }
        with self.sessions() as session, session.begin():
            for rule in self.analyzer.list_rules():
                stored = session.get(DetectionRule, rule["rule_id"])
                if stored is None:
                    for legacy_name in legacy_names.get(rule["rule_id"], ()):
                        stored = session.get(DetectionRule, legacy_name)
                        if stored is not None:
                            break
                if stored is None:
                    session.add(DetectionRule(
                        name=rule["rule_id"],
                        description=rule["description"],
                        threshold=rule["threshold"],
                        window_seconds=rule["window_seconds"],
                        severity=rule["severity"],
                        cooldown_seconds=rule["cooldown_seconds"],
                        enabled=rule["enabled"],
                    ))
                else:
                    if stored.name != rule["rule_id"]:
                        session.add(DetectionRule(
                            name=rule["rule_id"],
                            description=rule["description"],
                            threshold=stored.threshold,
                            window_seconds=stored.window_seconds,
                            severity=stored.severity or rule["severity"],
                            cooldown_seconds=stored.cooldown_seconds or rule["cooldown_seconds"],
                            enabled=stored.enabled,
                        ))
                    self.analyzer.configure_rule(
                        rule["rule_id"],
                        description=stored.description or rule["description"],
                        threshold=stored.threshold,
                        window_seconds=stored.window_seconds,
                        severity=stored.severity,
                        cooldown_seconds=stored.cooldown_seconds,
                        enabled=stored.enabled,
                    )

    def _reload_exclusions(self) -> None:
        now = utc_now()
        with self.sessions() as session:
            rows = session.scalars(
                select(DetectionExclusion)
                .where(DetectionExclusion.expires_at > now)
                .limit(self.MAX_ACTIVE_EXCLUSIONS + 1)
            ).all()
            if len(rows) > self.MAX_ACTIVE_EXCLUSIONS:
                raise RuntimeError("Active exclusion count exceeds the supported memory bound")
            values = [
                {"source_ip": row.source_ip, "rule_id": row.rule_id, "expires_at": _utc(row.expires_at)}
                for row in rows
            ]
        with self._exclusion_lock:
            self._exclusions = values

    def is_excluded(self, detection: Detection) -> bool:
        now = utc_now()
        with self._exclusion_lock:
            self._exclusions = [item for item in self._exclusions if item["expires_at"] > now]
            return any(
                item["source_ip"] == detection.source_ip
                and (item["rule_id"] is None or item["rule_id"] == detection.rule_id)
                for item in self._exclusions
            )

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue | None:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        with self._alert_lock:
            if len(self._alert_subscribers) >= 32:
                return None
            self._alert_subscribers[(loop, queue)] = AlertSubscriber(loop, queue)
        return queue

    def unsubscribe(self, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue) -> None:
        with self._alert_lock:
            self._alert_subscribers.pop((loop, queue), None)

    def publish(self, event: dict, message_type: str = "event") -> None:
        message = {"type": message_type, "event": event}
        scheduled = []
        with self._alert_lock:
            for key, subscriber in tuple(self._alert_subscribers.items()):
                if subscriber.loop.is_closed():
                    self._alert_subscribers.pop(key, None)
                    continue
                if len(subscriber.pending) == subscriber.pending.maxlen:
                    subscriber.pending.popleft()
                    self.notification_drops += 1
                subscriber.pending.append(message)
                if not subscriber.scheduled:
                    subscriber.scheduled = True
                    scheduled.append(subscriber)
        for subscriber in scheduled:
            try:
                subscriber.loop.call_soon_threadsafe(self._deliver_alert, subscriber)
            except RuntimeError:
                self.unsubscribe(subscriber.loop, subscriber.queue)

    def _deliver_alert(self, subscriber: AlertSubscriber) -> None:
        with self._alert_lock:
            if not subscriber.pending:
                subscriber.scheduled = False
                return
            message = subscriber.pending.popleft()
            if subscriber.queue.full():
                try:
                    subscriber.queue.get_nowait()
                    self.notification_drops += 1
                except asyncio.QueueEmpty:
                    pass
            subscriber.queue.put_nowait(message)
            if subscriber.pending:
                subscriber.loop.call_soon(self._deliver_alert, subscriber)
            else:
                subscriber.scheduled = False

    @staticmethod
    def event_data(event: SecurityEvent) -> dict:
        return {
            "id": event.id,
            "rule_id": event.rule_id,
            "category": event.category,
            "severity": event.severity,
            "description": event.description,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "protocol": event.protocol,
            "evidence": event.evidence,
            "evidence_fields": _json_field(event.evidence_fields),
            "risk_score": event.risk_score,
            "risk_explanation": event.risk_explanation,
            "acknowledged": event.acknowledged,
            "false_positive": event.false_positive,
            "analyst_notes": event.analyst_notes,
            "created_at": _timestamp(event.created_at),
        }

    @staticmethod
    def device_data(device: Device) -> dict:
        return {
            "id": device.id,
            "ip_address": device.ip_address,
            "ipv4_address": device.ipv4_address,
            "ipv6_address": device.ipv6_address,
            "mac_address": device.mac_address,
            "hostname": device.hostname,
            "vendor": device.vendor,
            "network_interface": device.network_interface,
            "discovery_source": device.discovery_source,
            "observation_status": device.observation_status,
            "trust_state": device.trust_state,
            "confidence": device.confidence,
            "analyst_notes": device.analyst_notes,
            "trusted": device.trusted,
            "first_seen": _timestamp(device.first_seen),
            "last_seen": _timestamp(device.last_seen),
        }

    def ingest(self, metadata: dict) -> None:
        self.persistence.submit(metadata)

    def audit_action(self, action: str, resource_type: str, resource_id: int | str | None = None, context: dict | None = None) -> None:
        with self.sessions() as session, session.begin():
            write_audit(session, action, resource_type, resource_id, context)

    def _persist_batch(self, metadata_batch: list[dict]) -> None:
        packets = []
        events = []
        with self.sessions() as session:
            for metadata in metadata_batch:
                packets.append(PacketMetadata(**metadata))
                detections = [
                    item for item in self.analyzer.observe(metadata)
                    if not self.is_excluded(item)
                ]
                for detection in detections:
                    events.append(SecurityEvent(
                        rule_id=detection.rule_id,
                        category=detection.category,
                        severity=detection.severity,
                        description=detection.description,
                        source_ip=detection.source_ip,
                        destination_ip=detection.destination_ip,
                        protocol=detection.protocol,
                        evidence=detection.evidence,
                        evidence_fields=json.dumps(detection.evidence_fields, separators=(",", ":")),
                        risk_score=detection.risk_score,
                        risk_explanation=detection.risk_explanation,
                    ))
                if metadata.get("protocol") == "ARP" and metadata.get("source_ip"):
                    self.discovery.submit(DeviceObservation(
                        ip_address=metadata["source_ip"],
                        mac_address=metadata.get("source_mac"),
                        interface=metadata.get("interface"),
                        source="passive_arp",
                        status="observed",
                        confidence=0.75 if metadata.get("source_mac") else 0.4,
                    ))
            session.add_all(packets)
            session.flush()
            events.extend(persist_ioc_matches(session, packets, metadata_batch))
            session.add_all(events)
            session.commit()
            for event in events:
                session.refresh(event)
                self.publish(self.event_data(event))

    def _publish_persisted_event(self, event: SecurityEvent) -> None:
        self.publish(self.event_data(event))

    def discovery_health(self) -> dict:
        return {
            "running": self.discovery.running,
            "queue_depth": self.discovery.queue_depth,
            "dropped_observations": self.discovery.dropped_observations,
            "source_errors": dict(self.discovery.source_errors),
            "last_error": self.discovery.last_error,
        }


def _retention_days() -> int:
    raw = os.environ.get("SNIFFER_RETENTION_DAYS", "0")
    try:
        days = int(raw)
    except ValueError as exc:
        raise ValueError("SNIFFER_RETENTION_DAYS must be a non-negative integer") from exc
    if days < 0:
        raise ValueError("SNIFFER_RETENTION_DAYS must be a non-negative integer")
    return days


def _timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _json_field(value: str | None) -> dict:
    if not value:
        return {}
    try:
        decoded = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return {"legacy_evidence": value}
    return decoded if isinstance(decoded, dict) else {}


def _interfaces() -> list[dict]:
    addresses = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    result = []
    for name, entries in addresses.items():
        ipv4 = next((entry.address for entry in entries if entry.family == socket.AF_INET), None)
        ipv6 = next((entry.address for entry in entries if entry.family == socket.AF_INET6), None)
        mac = next((entry.address for entry in entries if entry.family == psutil.AF_LINK), None)
        status = stats.get(name)
        result.append({
            "name": name,
            "ipv4_address": ipv4,
            "ipv6_address": ipv6,
            "mac_address": mac,
            "is_up": bool(status and status.isup),
            "speed_mbps": status.speed if status else 0,
        })
    return result


def create_app(sessions: sessionmaker = SessionLocal) -> FastAPI:
    state = AppState(sessions)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        engine = sessions.kw["bind"]
        run_migrations(engine)
        if state._retention_days:
            cleanup_retention(sessions, state._retention_days)
        state.start()
        try:
            yield
        finally:
            state.stop()

    app = FastAPI(title="Local Network Sniffer & Intrusion Notifier", version="0.2.0", lifespan=lifespan)
    app.state.monitor = state

    @app.websocket("/api/ws/alerts")
    async def alert_stream(websocket: WebSocket):
        origin = websocket.headers.get("origin")
        if not _trusted_websocket_origin(origin):
            await websocket.close(code=1008, reason="Untrusted WebSocket origin")
            return
        await websocket.accept()
        loop = asyncio.get_running_loop()
        queue = state.subscribe(loop)
        if queue is None:
            await websocket.close(code=1013, reason="Local alert subscriber capacity reached")
            return
        try:
            await websocket.send_json({"type": "connected"})
            while True:
                await websocket.send_json(await queue.get())
        except WebSocketDisconnect:
            pass
        finally:
            state.unsubscribe(loop, queue)

    @app.get("/api/health")
    def health():
        try:
            with sessions() as session:
                session.execute(select(1))
            database = "ok"
        except Exception:
            database = "error"
        engine = sessions.kw["bind"]
        database_size = None
        if engine.dialect.name == "sqlite" and engine.url.database not in (None, "", ":memory:"):
            try:
                database_size = Path(engine.url.database).stat().st_size
            except OSError:
                database_size = None
        return {
            "status": "ok" if database == "ok" else "degraded",
            "database": database,
            "database_size_bytes": database_size,
            "persistence": {
                "queue_depth": state.persistence.queue_depth,
                "queue_capacity": state.persistence.capacity,
                "in_flight": state.persistence.in_flight,
                "processed_batches": state.persistence.processed_batches,
                "processed_records": state.persistence.processed_records,
                "dropped_packets": state.persistence.dropped,
                "failed_writes": state.persistence.failed,
                "last_error": state.persistence.last_error,
            },
            "notifications": {
                "subscribers": len(state._alert_subscribers),
                "dropped_notifications": state.notification_drops,
            },
            "discovery": state.discovery_health(),
            "reports": {
                "running": state.report_worker.running,
                "queue_depth": state.report_worker.queue_depth,
                "failed_jobs": state.report_worker.failed,
                "last_error": state.report_worker.last_error,
            },
        }

    @app.get("/api/interfaces")
    def interfaces():
        return _interfaces()

    @app.get("/api/devices")
    def devices(
        q: str | None = Query(default=None, max_length=255),
        trust_state: str | None = Query(default=None, pattern="^(trusted|untrusted|unclassified)$"),
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ):
        statement = select(Device)
        if q:
            pattern = f"%{q.strip()}%"
            statement = statement.where(
                Device.ip_address.ilike(pattern)
                | Device.mac_address.ilike(pattern)
                | Device.hostname.ilike(pattern)
            )
        if trust_state:
            statement = statement.where(Device.trust_state == trust_state)
        statement = statement.order_by(Device.last_seen.desc()).offset(offset).limit(limit)
        with sessions() as session:
            return [state.device_data(device) for device in session.scalars(statement)]

    @app.get("/api/devices/stats")
    def device_stats():
        now = utc_now()
        with sessions() as session:
            total = session.scalar(select(func.count()).select_from(Device)) or 0
            trusted = session.scalar(select(func.count()).select_from(Device).where(Device.trust_state == "trusted")) or 0
            unclassified = session.scalar(select(func.count()).select_from(Device).where(Device.trust_state == "unclassified")) or 0
            recent = session.scalar(select(func.count()).select_from(Device).where(Device.last_seen >= now - timedelta(hours=24))) or 0
            new = session.scalar(select(func.count()).select_from(Device).where(Device.first_seen >= now - timedelta(hours=24))) or 0
        return {"total": total, "recent_24h": recent, "new_24h": new, "trusted": trusted, "unclassified": unclassified}

    @app.get("/api/devices/{device_id}")
    def device_detail(device_id: int):
        with sessions() as session:
            device = session.get(Device, device_id)
            if device is None:
                raise HTTPException(status_code=404, detail="Device not found")
            return state.device_data(device)

    @app.get("/api/devices/{device_id}/history")
    def device_history(device_id: int, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        with sessions() as session:
            if session.get(Device, device_id) is None:
                raise HTTPException(status_code=404, detail="Device not found")
            rows = session.scalars(
                select(DeviceHistory)
                .where(DeviceHistory.device_id == device_id)
                .order_by(DeviceHistory.observed_at.desc())
                .offset(offset)
                .limit(limit)
            )
            return [{
                "event_type": row.event_type,
                "ipv4_address": row.ipv4_address,
                "ipv6_address": row.ipv6_address,
                "mac_address": row.mac_address,
                "network_interface": row.network_interface,
                "discovery_source": row.discovery_source,
                "observation_status": row.observation_status,
                "trust_state": row.trust_state,
                "confidence": row.confidence,
                "observed_at": _timestamp(row.observed_at),
            } for row in rows]

    @app.post("/api/devices")
    def discover_device(payload: DeviceInput):
        try:
            ip = str(ipaddress.ip_address(payload.ip_address))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid IP address") from exc
        mac = _normalize_api_mac(payload.mac_address)
        parsed_ip = ipaddress.ip_address(ip)
        now = utc_now()
        event = None
        with state._device_identity_lock:
            with sessions() as session:
                device = session.scalar(select(Device).where(Device.ip_address == ip).order_by(Device.last_seen.desc()))
                if device is None and mac:
                    device = session.scalar(select(Device).where(Device.mac_address == mac).order_by(Device.last_seen.desc()))
                is_new = device is None
                if is_new:
                    device = Device(
                        ip_address=ip,
                        ipv4_address=ip if parsed_ip.version == 4 else None,
                        ipv6_address=ip if parsed_ip.version == 6 else None,
                        mac_address=mac,
                        hostname=payload.hostname,
                        discovery_source="api_observation",
                        observation_status="observed",
                        trust_state="unclassified",
                        confidence=0.25,
                        trusted=False,
                        first_seen=now,
                        last_seen=now,
                    )
                    session.add(device)
                    session.flush()
                    event = SecurityEvent(
                        category="new_device",
                        severity="informational",
                        description="A previously unseen device was observed",
                        source_ip=ip,
                        evidence=f"Source: API observation; MAC address: {mac or 'not available'}",
                        evidence_fields=json.dumps({"source": "api_observation"}),
                    )
                    session.add(event)
                else:
                    device.ip_address = ip
                    if parsed_ip.version == 4:
                        device.ipv4_address = ip
                    else:
                        device.ipv6_address = ip
                    device.mac_address = mac or device.mac_address
                    device.hostname = payload.hostname or device.hostname
                    device.last_seen = now
                session.add(DeviceHistory(
                    device_id=device.id,
                    event_type="discovered" if is_new else "observed",
                    ipv4_address=device.ipv4_address,
                    ipv6_address=device.ipv6_address,
                    mac_address=device.mac_address,
                    network_interface=device.network_interface,
                    discovery_source=device.discovery_source,
                    observation_status=device.observation_status,
                    trust_state=device.trust_state,
                    confidence=device.confidence,
                    observed_at=now,
                ))
                session.commit()
                session.refresh(device)
                if event is not None:
                    session.refresh(event)
                    state._publish_persisted_event(event)
                return state.device_data(device)

    @app.patch("/api/devices/{device_id}/trust")
    def set_trust(device_id: int, trusted: bool = Query(...)):
        with sessions() as session:
            device = session.get(Device, device_id)
            if device is None:
                raise HTTPException(status_code=404, detail="Device not found")
            device.trusted = trusted
            device.trust_state = "trusted" if trusted else "untrusted"
            session.add(DeviceHistory(
                device_id=device.id,
                event_type="trust_changed",
                ipv4_address=device.ipv4_address,
                ipv6_address=device.ipv6_address,
                mac_address=device.mac_address,
                network_interface=device.network_interface,
                discovery_source=device.discovery_source,
                observation_status=device.observation_status,
                trust_state=device.trust_state,
                confidence=device.confidence,
            ))
            write_audit(session, "device_trust_changed", "device", device.id, {"trust_state": device.trust_state})
            session.commit()
            return {"id": device.id, "trusted": device.trusted, "trust_state": device.trust_state}

    @app.patch("/api/devices/{device_id}/notes")
    def set_device_notes(device_id: int, payload: DeviceNotes):
        with sessions() as session:
            device = session.get(Device, device_id)
            if device is None:
                raise HTTPException(status_code=404, detail="Device not found")
            device.analyst_notes = payload.notes
            write_audit(session, "device_notes_updated", "device", device.id)
            session.commit()
            return {"id": device.id, "analyst_notes": device.analyst_notes}

    @app.get("/api/packets")
    def packets(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        with sessions() as session:
            rows = session.scalars(
                select(PacketMetadata).order_by(PacketMetadata.id.desc()).offset(offset).limit(limit)
            )
            return [{
                "observed_at": _timestamp(row.observed_at),
                "source_ip": row.source_ip,
                "destination_ip": row.destination_ip,
                "source_port": row.source_port,
                "destination_port": row.destination_port,
                "protocol": row.protocol,
                "packet_length": row.packet_length,
                "tcp_flags": row.tcp_flags,
                "dns_query_length": row.dns_query_length,
                "dns_label_count": row.dns_label_count,
                "dns_max_label_length": row.dns_max_label_length,
                "interface": row.interface,
            } for row in rows]

    @app.get("/api/events")
    def events(
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
        severity: str | None = Query(default=None, pattern="^(critical|high|medium|low|informational)$"),
        source_ip: str | None = Query(default=None, max_length=45),
        protocol: str | None = Query(default=None, max_length=12),
        rule_id: str | None = Query(default=None, max_length=64),
        since: datetime | None = None,
        until: datetime | None = None,
        acknowledged: bool | None = None,
        false_positive: bool | None = None,
    ):
        if since and until and _utc(since) > _utc(until):
            raise HTTPException(status_code=422, detail="since must be earlier than or equal to until")
        statement = select(SecurityEvent)
        if severity:
            statement = statement.where(SecurityEvent.severity == severity)
        if source_ip:
            try:
                source_ip = str(ipaddress.ip_address(source_ip))
            except ValueError as exc:
                raise HTTPException(status_code=422, detail="Invalid source IP address") from exc
            statement = statement.where(SecurityEvent.source_ip == source_ip)
        if protocol:
            statement = statement.where(SecurityEvent.protocol == protocol.upper())
        if rule_id:
            statement = statement.where(SecurityEvent.rule_id == rule_id)
        if since:
            statement = statement.where(SecurityEvent.created_at >= _utc(since))
        if until:
            statement = statement.where(SecurityEvent.created_at <= _utc(until))
        if acknowledged is not None:
            statement = statement.where(SecurityEvent.acknowledged == acknowledged)
        if false_positive is not None:
            statement = statement.where(SecurityEvent.false_positive == false_positive)
        statement = statement.order_by(SecurityEvent.id.desc()).offset(offset).limit(limit)
        with sessions() as session:
            return [state.event_data(row) for row in session.scalars(statement)]

    @app.patch("/api/events/{event_id}/acknowledge")
    def acknowledge_event(event_id: int):
        with sessions() as session:
            event = session.get(SecurityEvent, event_id)
            if event is None:
                raise HTTPException(status_code=404, detail="Event not found")
            event.acknowledged = True
            write_audit(session, "detection_acknowledged", "security_event", event.id)
            session.commit()
            session.refresh(event)
            state.publish(state.event_data(event), message_type="event_updated")
            return {"id": event.id, "acknowledged": True}

    @app.patch("/api/events/{event_id}/false-positive")
    def classify_false_positive(event_id: int, payload: FalsePositiveInput):
        with sessions() as session:
            event = session.get(SecurityEvent, event_id)
            if event is None:
                raise HTTPException(status_code=404, detail="Event not found")
            event.false_positive = payload.false_positive
            if payload.false_positive:
                event.acknowledged = True
            if payload.notes is not None:
                event.analyst_notes = payload.notes
            write_audit(session, "detection_false_positive_updated", "security_event", event.id, {
                "false_positive": event.false_positive,
            })
            session.commit()
            session.refresh(event)
            state.publish(state.event_data(event), message_type="event_updated")
            return state.event_data(event)

    @app.patch("/api/events/{event_id}/notes")
    def set_event_notes(event_id: int, payload: EventNotes):
        with sessions() as session:
            event = session.get(SecurityEvent, event_id)
            if event is None:
                raise HTTPException(status_code=404, detail="Event not found")
            event.analyst_notes = payload.notes
            write_audit(session, "detection_notes_updated", "security_event", event.id)
            session.commit()
            session.refresh(event)
            state.publish(state.event_data(event), message_type="event_updated")
            return state.event_data(event)

    @app.get("/api/detection-rules")
    def detection_rules():
        return state.analyzer.list_rules()

    @app.get("/api/detection-rules/{rule_id}")
    def detection_rule(rule_id: str):
        rule = state.analyzer.get_rule(rule_id)
        if rule is None:
            raise HTTPException(status_code=404, detail="Detection rule not found")
        return rule.__dict__

    @app.patch("/api/detection-rules/{rule_id}")
    def update_detection_rule(rule_id: str, payload: DetectionRuleUpdate):
        current = state.analyzer.get_rule(rule_id)
        if current is None:
            raise HTTPException(status_code=404, detail="Detection rule not found")
        updates = payload.model_dump(exclude_unset=True, exclude_none=True)
        try:
            updated = state.analyzer.configure_rule(rule_id, **updates)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            with sessions() as session, session.begin():
                row = session.get(DetectionRule, rule_id)
                row.description = updated.description
                row.threshold = updated.threshold
                row.window_seconds = updated.window_seconds
                row.severity = updated.severity
                row.cooldown_seconds = updated.cooldown_seconds
                row.enabled = updated.enabled
                if current.enabled != updated.enabled:
                    session.add(SuppressionAudit(
                        action="rule_enabled" if updated.enabled else "rule_disabled",
                        target=rule_id,
                        details="Detection rule enabled state changed",
                    ))
                write_audit(session, "detection_rule_updated", "detection_rule", rule_id, updates)
        except Exception:
            state.analyzer.configure_rule(rule_id, **current.__dict__)
            raise
        return updated.__dict__

    @app.get("/api/detection-exclusions")
    def list_exclusions(include_expired: bool = False):
        statement = select(DetectionExclusion).order_by(DetectionExclusion.expires_at.desc())
        if not include_expired:
            statement = statement.where(DetectionExclusion.expires_at > utc_now())
        with sessions() as session:
            rows = session.scalars(statement.limit(1000))
            return [{
                "id": row.id,
                "source_ip": row.source_ip,
                "rule_id": row.rule_id,
                "reason": row.reason,
                "created_at": _timestamp(row.created_at),
                "expires_at": _timestamp(row.expires_at),
                "expired": _utc(row.expires_at) <= utc_now(),
            } for row in rows]

    @app.post("/api/detection-exclusions", status_code=201)
    def create_exclusion(payload: ExclusionInput):
        try:
            source_ip = str(ipaddress.ip_address(payload.source_ip))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid source IP address") from exc
        if payload.rule_id and state.analyzer.get_rule(payload.rule_id) is None:
            raise HTTPException(status_code=422, detail="Unknown detection rule")
        now = utc_now()
        expires = now + timedelta(minutes=payload.duration_minutes)
        with state._exclusion_lock:
            with sessions() as session:
                active = session.scalar(
                    select(func.count())
                    .select_from(DetectionExclusion)
                    .where(DetectionExclusion.expires_at > now)
                ) or 0
                if active >= state.MAX_ACTIVE_EXCLUSIONS:
                    raise HTTPException(status_code=409, detail="Active exclusion capacity reached")
                exclusion = DetectionExclusion(
                    source_ip=source_ip,
                    rule_id=payload.rule_id,
                    reason=payload.reason,
                    created_at=now,
                    expires_at=expires,
                )
                session.add(exclusion)
                session.flush()
                session.add(SuppressionAudit(
                    action="exclusion_created",
                    target=payload.rule_id or "all_rules",
                    details=f"Source {source_ip} excluded until {_timestamp(expires)}: {payload.reason}",
                ))
                write_audit(session, "detection_exclusion_created", "detection_exclusion", exclusion.id, {
                    "source_ip": source_ip, "rule_id": payload.rule_id,
                    "expires_at": _timestamp(expires), "reason": payload.reason,
                })
                session.commit()
                session.refresh(exclusion)
        state._reload_exclusions()
        return {
            "id": exclusion.id,
            "source_ip": exclusion.source_ip,
            "rule_id": exclusion.rule_id,
            "reason": exclusion.reason,
            "created_at": _timestamp(exclusion.created_at),
            "expires_at": _timestamp(exclusion.expires_at),
        }

    @app.delete("/api/detection-exclusions/{exclusion_id}")
    def delete_exclusion(exclusion_id: int):
        with sessions() as session:
            exclusion = session.get(DetectionExclusion, exclusion_id)
            if exclusion is None:
                raise HTTPException(status_code=404, detail="Exclusion not found")
            session.add(SuppressionAudit(
                action="exclusion_removed",
                target=exclusion.rule_id or "all_rules",
                details=f"Removed source exclusion for {exclusion.source_ip}",
            ))
            write_audit(session, "detection_exclusion_removed", "detection_exclusion", exclusion.id, {
                "source_ip": exclusion.source_ip, "rule_id": exclusion.rule_id,
            })
            session.delete(exclusion)
            session.commit()
            state._reload_exclusions()
            return {"id": exclusion_id, "removed": True}

    @app.get("/api/detection-stats")
    def detection_stats(hours: int = Query(24, ge=1, le=720)):
        now = utc_now()
        cutoff = now - timedelta(hours=hours)
        bucket = func.strftime("%Y-%m-%dT%H:00:00", SecurityEvent.created_at)
        with sessions() as session:
            rows = session.execute(
                select(SecurityEvent.rule_id, SecurityEvent.severity, func.count())
                .where(SecurityEvent.created_at >= cutoff)
                .group_by(SecurityEvent.rule_id, SecurityEvent.severity)
            ).all()
            trend_rows = session.execute(
                select(bucket, func.count())
                .where(SecurityEvent.created_at >= cutoff)
                .group_by(bucket)
            ).all()
        counts = [{"rule_id": rule_id, "severity": severity, "count": count} for rule_id, severity, count in rows]
        by_hour = {timestamp: count for timestamp, count in trend_rows if timestamp is not None}
        current_hour = now.replace(minute=0, second=0, microsecond=0)
        start_hour = current_hour - timedelta(hours=hours - 1)
        trend = []
        for index in range(hours):
            point = start_hour + timedelta(hours=index)
            key = point.strftime("%Y-%m-%dT%H:00:00")
            trend.append({"timestamp": point.isoformat(), "count": by_hour.get(key, 0)})
        return {
            "hours": hours,
            "counts": counts,
            "trend": trend,
            "total": sum(item["count"] for item in counts),
        }

    @app.get("/api/discovery/health")
    def discovery_health():
        return state.discovery_health()

    @app.get("/api/capture")
    def capture_status():
        return {
            "running": state.capture.running,
            "worker_running": state.capture.worker_running,
            "interface": state.capture.interface,
            "dropped_packets": state.capture.dropped_packets,
            "error_count": state.capture.error_count,
            "last_error": state.capture.last_error,
            "persistence_queue_depth": state.persistence.queue_depth,
            "persistence_in_flight": state.persistence.in_flight,
            "persistence_dropped": state.persistence.dropped,
            "persistence_failed_writes": state.persistence.failed,
        }

    @app.post("/api/capture/start")
    def start_capture(payload: CaptureRequest):
        if not any(item["name"] == payload.interface for item in _interfaces()):
            raise HTTPException(status_code=404, detail="Network interface not found")
        try:
            state.capture.start(payload.interface, state.ingest, payload.authorization_acknowledged)
            try:
                state.audit_action("capture_started", "capture", context={"interface": payload.interface})
            except Exception:
                state.capture.stop()
                raise
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Capture could not start; check adapter availability and capture permissions") from exc
        return capture_status()

    @app.post("/api/capture/stop")
    def stop_capture():
        try:
            state.capture.stop()
            state.audit_action("capture_stopped", "capture")
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return capture_status()

    app.include_router(create_soc_router(sessions, state, state.report_worker))
    return app


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _normalize_api_mac(value: str | None) -> str | None:
    if value is None:
        return None
    mac = value.strip().replace("-", ":").lower()
    pieces = mac.split(":")
    if len(pieces) != 6 or any(len(piece) != 2 or any(char not in "0123456789abcdef" for char in piece) for piece in pieces):
        raise HTTPException(status_code=422, detail="Invalid MAC address")
    return mac


def _trusted_websocket_origin(origin: str | None) -> bool:
    if not origin:
        return True
    configured = os.environ.get("SNIFFER_TRUSTED_ORIGINS")
    allowed = {
        value.strip().rstrip("/")
        for value in (configured or (
            "http://127.0.0.1:5173,http://localhost:5173,"
            "http://127.0.0.1:8000,http://localhost:8000"
        )).split(",")
        if value.strip()
    }
    return origin.strip().rstrip("/") in allowed


app = create_app()
