from contextlib import asynccontextmanager
import asyncio
from datetime import datetime, timezone
import ipaddress
import socket
from threading import Lock

import psutil
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from .capture import CaptureEngine
from .db import Base, SessionLocal, migrate_legacy_packet_metadata
from .detection import TrafficAnalyzer
from .models import Device, PacketMetadata, SecurityEvent


class DeviceInput(BaseModel):
    ip_address: str
    mac_address: str | None = None
    hostname: str | None = None


class CaptureRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=128)
    authorization_acknowledged: bool = False


class AppState:
    def __init__(self, sessions: sessionmaker) -> None:
        self.sessions = sessions
        self.capture = CaptureEngine()
        self.analyzer = TrafficAnalyzer.from_environment()
        self._alert_lock = Lock()
        self._alert_subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        with self._alert_lock:
            self._alert_subscribers.add((loop, queue))
        return queue

    def unsubscribe(self, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue) -> None:
        with self._alert_lock:
            self._alert_subscribers.discard((loop, queue))

    def publish(self, event: dict, message_type: str = "event") -> None:
        message = {"type": message_type, "event": event}
        with self._alert_lock:
            subscribers = tuple(self._alert_subscribers)
        for loop, queue in subscribers:
            if loop.is_closed():
                self.unsubscribe(loop, queue)
                continue
            loop.call_soon_threadsafe(self._queue_alert, queue, message)

    @staticmethod
    def _queue_alert(queue: asyncio.Queue, message: dict) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        queue.put_nowait(message)

    @staticmethod
    def event_data(event: SecurityEvent) -> dict:
        return {
            "id": event.id,
            "category": event.category,
            "severity": event.severity,
            "description": event.description,
            "source_ip": event.source_ip,
            "evidence": event.evidence,
            "acknowledged": event.acknowledged,
            "created_at": event.created_at.isoformat(),
        }

    def ingest(self, metadata: dict) -> None:
        published = []
        with self.sessions() as session:
            session.add(PacketMetadata(**metadata))
            for detection in self.analyzer.observe(metadata):
                event = SecurityEvent(
                    category=detection.category,
                    severity=detection.severity,
                    description=detection.description,
                    source_ip=detection.source_ip,
                    evidence=detection.evidence,
                )
                session.add(event)
                published.append(event)
            session.commit()
            for event in published:
                session.refresh(event)
                self.publish(self.event_data(event))


def _interfaces() -> list[dict]:
    addresses = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    result = []
    for name, entries in addresses.items():
        ipv4 = next((entry.address for entry in entries if entry.family == socket.AF_INET), None)
        mac = next((entry.address for entry in entries if entry.family == psutil.AF_LINK), None)
        status = stats.get(name)
        result.append(
            {
                "name": name,
                "ipv4_address": ipv4,
                "mac_address": mac,
                "is_up": bool(status and status.isup),
                "speed_mbps": status.speed if status else 0,
            }
        )
    return result


def create_app(sessions: sessionmaker = SessionLocal) -> FastAPI:
    state = AppState(sessions)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        Base.metadata.create_all(bind=sessions.kw["bind"])
        migrate_legacy_packet_metadata(sessions.kw["bind"])
        yield
        state.capture.stop()

    app = FastAPI(title="Local Network Sniffer & Intrusion Notifier", version="0.1.0", lifespan=lifespan)
    app.state.monitor = state

    @app.websocket("/api/ws/alerts")
    async def alert_stream(websocket: WebSocket):
        await websocket.accept()
        loop = asyncio.get_running_loop()
        queue = state.subscribe(loop)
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
        return {"status": "ok" if database == "ok" else "degraded", "database": database}

    @app.get("/api/interfaces")
    def interfaces():
        return _interfaces()

    @app.get("/api/devices")
    def devices():
        with sessions() as session:
            return [
                {
                    "id": device.id,
                    "ip_address": device.ip_address,
                    "mac_address": device.mac_address,
                    "hostname": device.hostname,
                    "trusted": device.trusted,
                    "first_seen": device.first_seen,
                    "last_seen": device.last_seen,
                }
                for device in session.scalars(select(Device).order_by(Device.last_seen.desc()))
            ]

    @app.post("/api/devices")
    def discover_device(payload: DeviceInput):
        try:
            ip = str(ipaddress.ip_address(payload.ip_address))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid IP address") from exc
        mac = payload.mac_address.lower() if payload.mac_address else None
        with sessions() as session:
            device = session.scalar(select(Device).where(Device.ip_address == ip))
            now = datetime.now(timezone.utc)
            if device is None and mac:
                device = session.scalar(select(Device).where(Device.mac_address == mac))
            discovery_event = None
            if device is None:
                device = Device(ip_address=ip, mac_address=mac, hostname=payload.hostname)
                session.add(device)
                session.flush()
                discovery_event = SecurityEvent(
                    category="new_device",
                    severity="informational",
                    description="A previously unseen device was discovered",
                    source_ip=ip,
                    evidence=f"MAC address: {mac or 'not available'}",
                )
                session.add(discovery_event)
            else:
                device.ip_address = ip
                device.mac_address = mac or device.mac_address
                device.hostname = payload.hostname or device.hostname
                device.last_seen = now
            session.commit()
            session.refresh(device)
            if discovery_event is not None:
                session.refresh(discovery_event)
                state.publish(state.event_data(discovery_event))
            return {"id": device.id, "ip_address": device.ip_address, "mac_address": device.mac_address, "trusted": device.trusted}

    @app.patch("/api/devices/{device_id}/trust")
    def set_trust(device_id: int, trusted: bool = Query(...)):
        with sessions() as session:
            device = session.get(Device, device_id)
            if device is None:
                raise HTTPException(status_code=404, detail="Device not found")
            device.trusted = trusted
            session.commit()
            return {"id": device.id, "trusted": device.trusted}

    @app.get("/api/packets")
    def packets(limit: int = Query(100, ge=1, le=1000)):
        with sessions() as session:
            rows = session.scalars(select(PacketMetadata).order_by(PacketMetadata.id.desc()).limit(limit))
            return [
                {
                    "observed_at": row.observed_at,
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
                }
                for row in rows
            ]

    @app.get("/api/events")
    def events(limit: int = Query(100, ge=1, le=1000)):
        with sessions() as session:
            rows = session.scalars(select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(limit))
            return [state.event_data(row) for row in rows]

    @app.patch("/api/events/{event_id}/acknowledge")
    def acknowledge_event(event_id: int):
        with sessions() as session:
            event = session.get(SecurityEvent, event_id)
            if event is None:
                raise HTTPException(status_code=404, detail="Event not found")
            event.acknowledged = True
            session.commit()
            session.refresh(event)
            state.publish(state.event_data(event), message_type="event_updated")
            return {"id": event.id, "acknowledged": True}

    @app.get("/api/capture")
    def capture_status():
        return {
            "running": state.capture.running,
            "interface": state.capture.interface,
            "dropped_packets": state.capture.dropped_packets,
            "error_count": state.capture.error_count,
            "last_error": state.capture.last_error,
        }

    @app.post("/api/capture/start")
    def start_capture(payload: CaptureRequest):
        if not any(item["name"] == payload.interface for item in _interfaces()):
            raise HTTPException(status_code=404, detail="Network interface not found")
        try:
            state.capture.start(payload.interface, state.ingest, payload.authorization_acknowledged)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Capture could not start; check adapter availability and capture permissions") from exc
        return capture_status()

    @app.post("/api/capture/stop")
    def stop_capture():
        state.capture.stop()
        return capture_status()

    return app


app = create_app()
