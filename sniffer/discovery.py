from __future__ import annotations

from dataclasses import dataclass
import json
import platform
import re
import socket
import subprocess
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from queue import Empty, Full, Queue
from threading import Event, Lock, Thread
from typing import Callable

import psutil
from sqlalchemy import select

from .models import Device, DeviceHistory, SecurityEvent, utc_now


@dataclass(frozen=True)
class DeviceObservation:
    ip_address: str
    mac_address: str | None
    interface: str | None
    source: str
    status: str = "observed"
    confidence: float = 0.7


def _normalized_mac(value: str | None) -> str | None:
    if not value:
        return None
    normalized = value.strip().replace("-", ":").lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
        return None
    return normalized


def parse_windows_neighbors(output: str, source: str = "windows_neighbor") -> list[DeviceObservation]:
    try:
        decoded = json.loads(output)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Windows neighbor command returned invalid JSON") from exc
    rows = decoded if isinstance(decoded, list) else [decoded]
    observations = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        address = row.get("IPAddress") or row.get("IP")
        if not address:
            continue
        try:
            normalized_ip = str(ip_address(address))
        except ValueError:
            continue
        state = str(row.get("State") or "unknown").lower()
        if state in {"incomplete", "unreachable", "failed"}:
            continue
        observations.append(
            DeviceObservation(
                ip_address=normalized_ip,
                mac_address=_normalized_mac(row.get("LinkLayerAddress") or row.get("MACAddress")),
                interface=str(row.get("InterfaceAlias") or row.get("InterfaceIndex") or "") or None,
                source=source,
                status=state if state in {"reachable", "stale", "delay", "probe", "permanent"} else "observed",
                confidence=0.85 if state in {"reachable", "permanent"} else 0.65,
            )
        )
    return observations


def parse_linux_neighbors(output: str, source: str = "neighbor_table") -> list[DeviceObservation]:
    observations = []
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        try:
            address = str(ip_address(parts[0]))
        except ValueError:
            continue
        if any(state in {"FAILED", "INCOMPLETE"} for state in parts[1:]):
            continue
        interface = None
        mac = None
        if "dev" in parts:
            index = parts.index("dev")
            if index + 1 < len(parts):
                interface = parts[index + 1]
        if "lladdr" in parts:
            index = parts.index("lladdr")
            if index + 1 < len(parts):
                mac = _normalized_mac(parts[index + 1])
        state = next((token.lower() for token in parts if token in {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}), "observed")
        observations.append(
            DeviceObservation(
                ip_address=address,
                mac_address=mac,
                interface=interface,
                source=source,
                status=state,
                confidence=0.8 if state in {"reachable", "permanent"} else 0.6,
            )
        )
    return observations


def local_interface_observations() -> list[DeviceObservation]:
    observations = []
    for interface, addresses in psutil.net_if_addrs().items():
        mac = next(
            (_normalized_mac(entry.address) for entry in addresses if entry.family == psutil.AF_LINK),
            None,
        )
        for entry in addresses:
            if entry.family not in {socket.AF_INET, socket.AF_INET6}:
                continue
            try:
                address = str(ip_address(entry.address.split("%", 1)[0]))
            except ValueError:
                continue
            observations.append(
                DeviceObservation(
                    ip_address=address,
                    mac_address=mac,
                    interface=interface,
                    source="local_interface",
                    status="online",
                    confidence=1.0,
                )
            )
    return observations


class DeviceDiscovery:
    """Read-only neighbor discovery plus bounded passive ARP observation handling."""

    def __init__(
        self,
        sessions,
        on_new_device: Callable[[SecurityEvent], None],
        queue_size: int = 512,
        poll_seconds: float = 60,
        system_name: str | None = None,
        command_runner: Callable = subprocess.run,
        identity_lock: Lock | None = None,
    ) -> None:
        if queue_size < 1 or poll_seconds <= 0:
            raise ValueError("queue_size and poll_seconds must be positive")
        self.sessions = sessions
        self.on_new_device = on_new_device
        self.poll_seconds = poll_seconds
        self.system_name = system_name or platform.system()
        self.command_runner = command_runner
        self.identity_lock = identity_lock or Lock()
        self._queue: Queue[DeviceObservation] = Queue(maxsize=queue_size)
        self._stop = Event()
        self._lock = Lock()
        self._thread: Thread | None = None
        self.dropped_observations = 0
        self.source_errors: dict[str, int] = {}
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
            self._thread = Thread(target=self._run, daemon=True, name="sniffer-device-discovery")
            self._thread.start()

    def submit(self, observation: DeviceObservation) -> bool:
        try:
            self._queue.put_nowait(observation)
            return True
        except Full:
            self.dropped_observations += 1
            return False

    def stop(self, timeout: float = 10) -> bool:
        self._stop.set()
        with self._lock:
            thread = self._thread
        if thread is not None:
            thread.join(timeout=max(timeout, 0))
        stopped = thread is None or not thread.is_alive()
        if stopped:
            with self._lock:
                if self._thread is thread:
                    self._thread = None
        return stopped

    def _record_error(self, source: str, error: Exception) -> None:
        self.source_errors[source] = self.source_errors.get(source, 0) + 1
        self.last_error = f"{source}: {str(error)[:400] or error.__class__.__name__}"

    def _poll_neighbors(self) -> None:
        if self.system_name == "Windows":
            for family in ("IPv4", "IPv6"):
                command = (
                    "ConvertTo-Json -InputObject @(Get-NetNeighbor -AddressFamily "
                    f"{family} -ErrorAction Stop | Select-Object IPAddress,LinkLayerAddress,"
                    "InterfaceAlias,InterfaceIndex,State) -Compress"
                )
                try:
                    result = self.command_runner(
                        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=True,
                    )
                    observations = parse_windows_neighbors(result.stdout, f"windows_{family.lower()}_neighbor")
                    for observation in observations:
                        self.submit(observation)
                except Exception as exc:
                    self._record_error(f"windows_{family.lower()}_neighbor", exc)
        elif self.system_name == "Linux":
            for family, args in (("ipv4_neighbor", ["ip", "neigh"]), ("ipv6_neighbor", ["ip", "-6", "neigh"])):
                try:
                    result = self.command_runner(args, capture_output=True, text=True, timeout=10, check=True)
                    for observation in parse_linux_neighbors(result.stdout, family):
                        self.submit(observation)
                except Exception as exc:
                    self._record_error(family, exc)
        else:
            self._record_error("neighbor_table", RuntimeError(f"unsupported platform: {self.system_name}"))

    def _run(self) -> None:
        try:
            for observation in local_interface_observations():
                self.submit(observation)
        except Exception as exc:
            self._record_error("local_interface", exc)
        self._poll_neighbors()
        next_poll = datetime.now(timezone.utc) + timedelta(seconds=self.poll_seconds)
        while not self._stop.is_set() or not self._queue.empty():
            if not self._stop.is_set() and datetime.now(timezone.utc) >= next_poll:
                try:
                    for item in local_interface_observations():
                        self.submit(item)
                except Exception as exc:
                    self._record_error("local_interface", exc)
                self._poll_neighbors()
                next_poll = datetime.now(timezone.utc) + timedelta(seconds=self.poll_seconds)
                try:
                    self._mark_stale()
                except Exception as exc:
                    self._record_error("stale_cleanup", exc)
            try:
                observation = self._queue.get(timeout=0.1)
            except Empty:
                continue
            try:
                self._upsert(observation)
            except Exception as exc:
                self._record_error(observation.source, exc)
            finally:
                self._queue.task_done()

    def _upsert(self, observation: DeviceObservation) -> None:
        with self.identity_lock:
            self._upsert_locked(observation)

    def _upsert_locked(self, observation: DeviceObservation) -> None:
        try:
            normalized_ip = str(ip_address(observation.ip_address))
        except ValueError:
            raise ValueError("observation contains an invalid IP address")
        mac = _normalized_mac(observation.mac_address)
        parsed_ip = ip_address(normalized_ip)
        now = utc_now()
        with self.sessions() as session:
            device = None
            if mac:
                device = session.scalar(
                    select(Device).where(
                        Device.mac_address == mac,
                        Device.network_interface == observation.interface,
                    ).order_by(Device.last_seen.desc())
                )
            if device is None:
                device = session.scalar(
                    select(Device).where(
                        Device.ip_address == normalized_ip,
                        Device.network_interface == observation.interface,
                    ).order_by(Device.last_seen.desc())
                )
            if device is None:
                ip_matches = session.scalars(
                    select(Device).where(Device.ip_address == normalized_ip).order_by(Device.last_seen.desc()).limit(2)
                ).all()
                if len(ip_matches) == 1 and (
                    ip_matches[0].network_interface is None or observation.interface is None
                ):
                    device = ip_matches[0]
            is_new = device is None
            if is_new:
                device = Device(
                    ip_address=normalized_ip,
                    ipv4_address=normalized_ip if parsed_ip.version == 4 else None,
                    ipv6_address=normalized_ip if parsed_ip.version == 6 else None,
                    mac_address=mac,
                    network_interface=observation.interface,
                    discovery_source=observation.source,
                    observation_status=observation.status,
                    confidence=observation.confidence,
                    trust_state="unclassified",
                    trusted=False,
                    first_seen=now,
                    last_seen=now,
                )
                session.add(device)
                session.flush()
            else:
                previous = (
                    device.ip_address,
                    device.mac_address,
                    device.network_interface,
                    device.discovery_source,
                    device.observation_status,
                    device.trust_state,
                )
                device.ip_address = normalized_ip
                if parsed_ip.version == 4:
                    device.ipv4_address = normalized_ip
                else:
                    device.ipv6_address = normalized_ip
                device.mac_address = mac or device.mac_address
                device.network_interface = observation.interface or device.network_interface
                device.discovery_source = observation.source
                device.observation_status = observation.status
                device.confidence = observation.confidence
                device.last_seen = now
                current = (
                    device.ip_address,
                    device.mac_address,
                    device.network_interface,
                    device.discovery_source,
                    device.observation_status,
                    device.trust_state,
                )
                if previous == current:
                    session.commit()
                    return
            history = DeviceHistory(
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
            )
            session.add(history)
            event = None
            if is_new and observation.source != "local_interface":
                event = SecurityEvent(
                    category="new_device",
                    severity="informational",
                    description="A previously unseen device was observed",
                    source_ip=normalized_ip,
                    evidence=f"Source: {observation.source}; interface: {observation.interface or 'unknown'}",
                    evidence_fields=json.dumps({"source": observation.source, "interface": observation.interface}),
                )
                session.add(event)
            session.commit()
            if event is not None:
                session.refresh(event)
                self.on_new_device(event)

    def _mark_stale(self) -> None:
        cutoff = utc_now() - timedelta(seconds=max(self.poll_seconds * 3, 300))
        with self.sessions() as session:
            stale = session.scalars(
                select(Device).where(
                    Device.observation_status != "stale",
                    Device.last_seen < cutoff,
                )
            ).all()
            for device in stale:
                device.observation_status = "stale"
                session.add(DeviceHistory(
                    device_id=device.id,
                    event_type="status_changed",
                    ipv4_address=device.ipv4_address,
                    ipv6_address=device.ipv6_address,
                    mac_address=device.mac_address,
                    network_interface=device.network_interface,
                    discovery_source=device.discovery_source,
                    observation_status="stale",
                    trust_state=device.trust_state,
                    confidence=device.confidence,
                ))
            session.commit()
