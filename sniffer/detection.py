from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import math
import os
from time import monotonic


@dataclass(frozen=True)
class Detection:
    category: str
    severity: str
    description: str
    source_ip: str
    evidence: str


class TrafficAnalyzer:
    """Bounded sliding-window indicators; findings are not claims of malicious intent."""

    def __init__(
        self,
        syn_threshold: int = 30,
        scan_threshold: int = 20,
        udp_threshold: int = 100,
        icmp_threshold: int = 50,
        connection_threshold: int = 30,
        packet_rate_threshold: int = 500,
        dns_query_length_threshold: int = 100,
        window_seconds: float = 10.0,
        cooldown_seconds: float = 30.0,
        max_sources: int = 4096,
        max_events_per_window: int = 2048,
    ) -> None:
        if min(
            syn_threshold,
            scan_threshold,
            udp_threshold,
            icmp_threshold,
            connection_threshold,
            packet_rate_threshold,
            dns_query_length_threshold,
            max_sources,
            max_events_per_window,
        ) < 1 or not math.isfinite(window_seconds) or window_seconds <= 0 or not math.isfinite(cooldown_seconds) or cooldown_seconds < 0:
            raise ValueError("thresholds and windows must be positive")
        self.syn_threshold = syn_threshold
        self.scan_threshold = scan_threshold
        self.udp_threshold = udp_threshold
        self.icmp_threshold = icmp_threshold
        self.connection_threshold = connection_threshold
        self.packet_rate_threshold = packet_rate_threshold
        self.dns_query_length_threshold = dns_query_length_threshold
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self.max_sources = max_sources
        self.max_events_per_window = max_events_per_window
        self._syn: OrderedDict[str, deque[float]] = OrderedDict()
        self._ports: OrderedDict[str, deque[tuple[float, int]]] = OrderedDict()
        self._udp: OrderedDict[str, deque[float]] = OrderedDict()
        self._icmp: OrderedDict[str, deque[float]] = OrderedDict()
        self._packets: OrderedDict[str, deque[float]] = OrderedDict()
        self._connections: OrderedDict[tuple[str, str, int], deque[float]] = OrderedDict()
        self._last_alert: OrderedDict[tuple[str, str], float] = OrderedDict()

    @classmethod
    def from_environment(cls) -> TrafficAnalyzer:
        integer_defaults = {
            "syn_threshold": 30,
            "scan_threshold": 20,
            "udp_threshold": 100,
            "icmp_threshold": 50,
            "connection_threshold": 30,
            "packet_rate_threshold": 500,
            "dns_query_length_threshold": 100,
        }
        float_defaults = {
            "window_seconds": 10.0,
            "cooldown_seconds": 30.0,
        }
        values = {}
        for name, default in integer_defaults.items():
            raw = os.environ.get(f"SNIFFER_{name.upper()}")
            try:
                values[name] = int(raw) if raw is not None else default
            except ValueError as exc:
                raise ValueError(f"SNIFFER_{name.upper()} must be an integer") from exc
        for name, default in float_defaults.items():
            raw = os.environ.get(f"SNIFFER_DETECTION_{name.upper()}")
            try:
                values[name] = float(raw) if raw is not None else default
            except ValueError as exc:
                raise ValueError(f"SNIFFER_DETECTION_{name.upper()} must be a number") from exc
        return cls(**values)

    def observe(self, packet: dict, now: float | None = None) -> list[Detection]:
        source_ip = packet.get("source_ip")
        if not source_ip:
            return []
        current = monotonic() if now is None else now
        detections = []
        packet_events = self._source_window(self._packets, source_ip)
        packet_events.append(current)
        self._prune(packet_events, current, paired=False)
        if len(packet_events) >= self.packet_rate_threshold and self._cooldown("packet_rate", source_ip, current):
            detections.append(
                Detection(
                    "abnormal_packet_rate",
                    "high",
                    "Elevated packet rate observed from a single source",
                    source_ip,
                    f"{len(packet_events)} packets within {self.window_seconds:g} seconds",
                )
            )

        protocol = packet.get("protocol")
        for protocol_name, windows, threshold, category, severity in (
            ("UDP", self._udp, self.udp_threshold, "udp_traffic_anomaly", "medium"),
            ("ICMP", self._icmp, self.icmp_threshold, "icmp_traffic_anomaly", "medium"),
        ):
            if protocol == protocol_name:
                events = self._source_window(windows, source_ip)
                events.append(current)
                self._prune(events, current, paired=False)
                if len(events) >= threshold and self._cooldown(protocol_name.lower(), source_ip, current):
                    detections.append(
                        Detection(
                            category,
                            severity,
                            f"Elevated {protocol_name} packet rate observed",
                            source_ip,
                            f"{len(events)} {protocol_name} packets within {self.window_seconds:g} seconds",
                        )
                    )

        query_length = packet.get("dns_query_length")
        max_label_length = packet.get("dns_max_label_length")
        suspicious_dns_length = (
            query_length is not None and query_length >= self.dns_query_length_threshold
        ) or (max_label_length is not None and max_label_length >= 50)
        if suspicious_dns_length and self._cooldown("dns_pattern", source_ip, current):
            detections.append(
                Detection(
                    "suspicious_dns_pattern",
                    "medium",
                    "Unusually long DNS query metadata observed",
                    source_ip,
                    f"Query length: {query_length or 0} bytes; longest label: {max_label_length or 0} bytes",
                )
            )

        if packet.get("protocol") == "TCP" and packet.get("tcp_flags") == "S":
            events = self._source_window(self._syn, source_ip)
            events.append(current)
            self._prune(events, current, paired=False)
            if len(events) >= self.syn_threshold and self._cooldown("syn", source_ip, current):
                detections.append(
                    Detection(
                        "potential_flooding",
                        "high",
                        "Elevated SYN packet rate observed",
                        source_ip,
                        f"{len(events)} SYN packets within {self.window_seconds:g} seconds",
                    )
                )
        destination_port = packet.get("destination_port")
        if packet.get("protocol") == "TCP" and destination_port is not None:
            destination_ip = packet.get("destination_ip") or "unknown"
            if packet.get("tcp_flags") == "S":
                connection_key = (source_ip, destination_ip, int(destination_port))
                connection_events = self._key_window(self._connections, connection_key)
                connection_events.append(current)
                self._prune(connection_events, current, paired=False)
                if (
                    len(connection_events) >= self.connection_threshold
                    and self._cooldown("connections", source_ip, current)
                ):
                    detections.append(
                        Detection(
                            "repeated_connection_attempts",
                            "medium",
                            "Repeated TCP connection attempts observed",
                            source_ip,
                            f"{len(connection_events)} SYN packets to {destination_ip}:{destination_port} within {self.window_seconds:g} seconds",
                        )
                    )
            ports = self._source_window(self._ports, source_ip)
            ports.append((current, destination_port))
            self._prune(ports, current, paired=True)
            distinct_ports = len({port for _, port in ports})
            if distinct_ports >= self.scan_threshold and self._cooldown("scan", source_ip, current):
                detections.append(
                    Detection(
                        "port_scan_indicator",
                        "medium",
                        "Connections to many distinct TCP ports observed",
                        source_ip,
                        f"{distinct_ports} destination ports within {self.window_seconds:g} seconds",
                    )
                )
        return detections

    def _prune(self, events, now: float, paired: bool) -> None:
        cutoff = now - self.window_seconds
        while events and (events[0][0] if paired else events[0]) < cutoff:
            events.popleft()

    def _cooldown(self, rule: str, source_ip: str, now: float) -> bool:
        key = (rule, source_ip)
        previous = self._last_alert.get(key, float("-inf"))
        if now - previous < self.cooldown_seconds:
            return False
        if key not in self._last_alert and len(self._last_alert) >= self.max_sources * 2:
            self._last_alert.popitem(last=False)
        self._last_alert[key] = now
        self._last_alert.move_to_end(key)
        return True

    def _source_window(self, windows: OrderedDict, source_ip: str):
        return self._key_window(windows, source_ip)

    def _key_window(self, windows: OrderedDict, key):
        events = windows.get(key)
        if events is None:
            if len(windows) >= self.max_sources:
                windows.popitem(last=False)
            events = deque(maxlen=self.max_events_per_window)
            windows[key] = events
        else:
            windows.move_to_end(key)
        return events
