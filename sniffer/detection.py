from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import asdict, dataclass, replace
import math
import os
from threading import RLock
from time import monotonic


@dataclass(frozen=True)
class RuleConfig:
    rule_id: str
    name: str
    description: str
    threshold: int
    window_seconds: float
    severity: str
    cooldown_seconds: float
    enabled: bool = True


@dataclass(frozen=True)
class Detection:
    category: str
    severity: str
    description: str
    source_ip: str
    evidence: str
    rule_id: str
    destination_ip: str | None
    protocol: str | None
    evidence_fields: dict
    risk_score: int
    risk_explanation: str


_SEVERITY_BASE = {"informational": 5, "low": 25, "medium": 45, "high": 65, "critical": 85}
_RULE_METADATA = (
    ("syn_rate", "TCP SYN-rate anomaly", "Elevated TCP SYN packets from one source", "potential_flooding", 30, "high"),
    ("tcp_port_scan", "TCP distinct destination ports", "Many distinct TCP destination ports observed from one source", "port_scan_indicator", 20, "medium"),
    ("repeated_connections", "Repeated connection attempts", "Repeated TCP SYN attempts to one destination and port", "repeated_connection_attempts", 30, "medium"),
    ("udp_rate", "UDP packet-rate anomaly", "Elevated UDP packet rate from one source", "udp_traffic_anomaly", 100, "medium"),
    ("icmp_rate", "ICMP packet-rate anomaly", "Elevated ICMP packet rate from one source", "icmp_traffic_anomaly", 50, "medium"),
    ("dns_metadata", "DNS metadata behavior", "Unusually long DNS query shape metadata", "suspicious_dns_pattern", 100, "medium"),
    ("source_traffic_spike", "Per-source traffic spike", "High packet volume from one source", "abnormal_packet_rate", 500, "high"),
    ("destination_concentration", "Destination traffic concentration", "High packet volume concentrated on one destination", "destination_traffic_concentration", 1000, "medium"),
    ("protocol_volume", "Protocol volume anomaly", "High volume for one protocol from one source", "protocol_volume_anomaly", 1000, "medium"),
)


class TrafficAnalyzer:
    """Bounded, per-source evidence indicators; thresholds are not compromise verdicts."""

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
        integer_thresholds = (
            syn_threshold, scan_threshold, udp_threshold, icmp_threshold, connection_threshold,
            packet_rate_threshold, dns_query_length_threshold, max_sources, max_events_per_window,
        )
        if min(integer_thresholds) < 1:
            raise ValueError("thresholds and bounds must be positive")
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be finite and positive")
        if not math.isfinite(cooldown_seconds) or cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be finite and non-negative")
        self.max_sources = max_sources
        self.max_events_per_window = max_events_per_window
        self._lock = RLock()
        self._windows: OrderedDict[tuple[str, str], deque[tuple[float, int | None]]] = OrderedDict()
        self._last_alert: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._alert_history: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self._last_cleanup = 0.0
        base_window = window_seconds
        base_cooldown = cooldown_seconds
        thresholds = {
            "syn_rate": syn_threshold,
            "tcp_port_scan": scan_threshold,
            "repeated_connections": connection_threshold,
            "udp_rate": udp_threshold,
            "icmp_rate": icmp_threshold,
            "dns_metadata": dns_query_length_threshold,
            "source_traffic_spike": packet_rate_threshold,
            "destination_concentration": 1000,
            "protocol_volume": 1000,
        }
        self._rules: dict[str, RuleConfig] = {
            rule_id: RuleConfig(
                rule_id=rule_id,
                name=name,
                description=description,
                threshold=thresholds[rule_id],
                window_seconds=base_window,
                severity=severity,
                cooldown_seconds=base_cooldown,
            )
            for rule_id, name, description, _category, _default, severity in _RULE_METADATA
        }

    @classmethod
    def from_environment(cls) -> TrafficAnalyzer:
        integer_env = {
            "syn_threshold": 30,
            "scan_threshold": 20,
            "udp_threshold": 100,
            "icmp_threshold": 50,
            "connection_threshold": 30,
            "packet_rate_threshold": 500,
            "dns_query_length_threshold": 100,
        }
        float_env = {"window_seconds": 10.0, "cooldown_seconds": 30.0}
        values = {}
        for name, default in integer_env.items():
            raw = os.environ.get(f"SNIFFER_{name.upper()}")
            try:
                values[name] = int(raw) if raw is not None else default
            except ValueError as exc:
                raise ValueError(f"SNIFFER_{name.upper()} must be an integer") from exc
        for name, default in float_env.items():
            env_name = f"SNIFFER_DETECTION_{name.upper()}"
            raw = os.environ.get(env_name)
            try:
                values[name] = float(raw) if raw is not None else default
            except ValueError as exc:
                raise ValueError(f"{env_name} must be a number") from exc
        return cls(**values)

    def list_rules(self) -> list[dict]:
        with self._lock:
            return [asdict(rule) for rule in self._rules.values()]

    @property
    def syn_threshold(self) -> int:
        return self._rules["syn_rate"].threshold

    @property
    def scan_threshold(self) -> int:
        return self._rules["tcp_port_scan"].threshold

    @property
    def udp_threshold(self) -> int:
        return self._rules["udp_rate"].threshold

    @property
    def icmp_threshold(self) -> int:
        return self._rules["icmp_rate"].threshold

    @property
    def connection_threshold(self) -> int:
        return self._rules["repeated_connections"].threshold

    @property
    def packet_rate_threshold(self) -> int:
        return self._rules["source_traffic_spike"].threshold

    @property
    def dns_query_length_threshold(self) -> int:
        return self._rules["dns_metadata"].threshold

    @property
    def window_seconds(self) -> float:
        return self._rules["syn_rate"].window_seconds

    @property
    def cooldown_seconds(self) -> float:
        return self._rules["syn_rate"].cooldown_seconds

    def get_rule(self, rule_id: str) -> RuleConfig | None:
        with self._lock:
            return self._rules.get(rule_id)

    def configure_rule(self, rule_id: str, **updates) -> RuleConfig:
        with self._lock:
            current = self._rules.get(rule_id)
            if current is None:
                raise KeyError(rule_id)
            candidate = replace(current, **updates)
            if candidate.threshold < 1:
                raise ValueError("threshold must be positive")
            if not math.isfinite(candidate.window_seconds) or not 0.1 <= candidate.window_seconds <= 86400:
                raise ValueError("window_seconds must be between 0.1 and 86400")
            if not math.isfinite(candidate.cooldown_seconds) or not 0 <= candidate.cooldown_seconds <= 604800:
                raise ValueError("cooldown_seconds must be between 0 and 604800")
            if candidate.severity not in _SEVERITY_BASE:
                raise ValueError("severity is not supported")
            self._rules[rule_id] = candidate
            return candidate

    def observe(self, packet: dict, now: float | None = None) -> list[Detection]:
        source_ip = packet.get("source_ip")
        if not source_ip:
            return []
        if now is not None and not math.isfinite(now):
            raise ValueError("now must be finite")
        detections = []
        protocol = str(packet.get("protocol") or "OTHER").upper()
        destination_ip = packet.get("destination_ip")
        destination_port = packet.get("destination_port")
        tcp_syn = protocol == "TCP" and packet.get("tcp_flags") == "S"
        with self._lock:
            current = monotonic() if now is None else now
            self._cleanup(current)
            checks: list[tuple[str, str, int | None, str | None, str | None]] = []
            if tcp_syn:
                checks.append(("syn_rate", source_ip, None, destination_ip, protocol))
                if destination_port is not None:
                    checks.append((
                        "repeated_connections",
                        f"{source_ip}|{destination_ip or 'unknown'}|{destination_port}",
                        None,
                        destination_ip,
                        protocol,
                    ))
            if protocol == "TCP" and destination_port is not None:
                checks.append(("tcp_port_scan", source_ip, int(destination_port), destination_ip, protocol))
            if protocol in {"UDP", "ICMP"}:
                checks.append((f"{protocol.lower()}_rate", source_ip, None, destination_ip, protocol))
            checks.append(("source_traffic_spike", source_ip, None, destination_ip, protocol))
            if destination_ip:
                checks.append(("destination_concentration", str(destination_ip), None, destination_ip, protocol))
            checks.append(("protocol_volume", f"{source_ip}|{protocol}", None, destination_ip, protocol))

            for rule_id, scope, value, target, observed_protocol in checks:
                self._record(rule_id, scope, current, value)
                config = self._rules[rule_id]
                if not config.enabled:
                    continue
                window = self._window(rule_id, scope)
                self._prune(window, current - config.window_seconds)
                if rule_id == "tcp_port_scan":
                    observed = len({item for _time, item in window if item is not None})
                    metric = "distinct_destination_ports"
                elif rule_id == "source_traffic_spike":
                    observed = len(window)
                    metric = "packets"
                else:
                    observed = len(window)
                    metric = "packets"
                if observed >= config.threshold and self._cooldown(rule_id, source_ip, current, config.cooldown_seconds):
                    metadata = {
                        "metric": metric,
                        "observed": observed,
                        "threshold": config.threshold,
                        "window_seconds": config.window_seconds,
                        "scope": scope,
                    }
                    detections.append(self._detection(
                        rule_id, source_ip, target, observed_protocol, metadata,
                    ))

            dns_length = packet.get("dns_query_length")
            dns_label_length = packet.get("dns_max_label_length")
            dns_config = self._rules["dns_metadata"]
            if dns_length is not None or dns_label_length is not None:
                dns_window = self._window("dns_metadata", source_ip)
                dns_window.append((current, dns_length))
                self._prune(dns_window, current - dns_config.window_seconds)
            if (
                dns_config.enabled
                and (dns_length is not None or dns_label_length is not None)
                and (
                    (dns_length is not None and dns_length >= dns_config.threshold)
                    or (dns_label_length is not None and dns_label_length >= min(50, dns_config.threshold))
                )
                and self._cooldown("dns_metadata", source_ip, current, dns_config.cooldown_seconds)
            ):
                fields = {
                    "query_length": dns_length,
                    "label_count": packet.get("dns_label_count"),
                    "max_label_length": dns_label_length,
                    "queries_in_window": len(self._windows.get(("dns_metadata", source_ip), ())),
                    "threshold": dns_config.threshold,
                    "window_seconds": dns_config.window_seconds,
                }
                detections.append(self._detection(
                    "dns_metadata", source_ip, destination_ip, "UDP", fields,
                ))
        return detections

    def _record(self, rule_id: str, scope: str, now: float, value: int | None) -> None:
        config = self._rules[rule_id]
        if not config.enabled:
            return
        window = self._window(rule_id, scope)
        window.append((now, value))
        self._prune(window, now - config.window_seconds)

    def _window(self, rule_id: str, scope: str) -> deque[tuple[float, int | None]]:
        key = (rule_id, scope)
        window = self._windows.get(key)
        if window is None:
            if len(self._windows) >= self.max_sources:
                self._windows.popitem(last=False)
            window = deque(maxlen=self.max_events_per_window)
            self._windows[key] = window
        else:
            self._windows.move_to_end(key)
        return window

    @staticmethod
    def _prune(window: deque, cutoff: float) -> None:
        while window and window[0][0] < cutoff:
            window.popleft()

    def _cooldown(self, rule_id: str, source_ip: str, now: float, cooldown: float) -> bool:
        key = (rule_id, source_ip)
        previous = self._last_alert.get(key, float("-inf"))
        if now - previous < cooldown:
            return False
        history_limit = self.max_sources * len(_RULE_METADATA)
        if key not in self._last_alert and len(self._last_alert) >= history_limit:
            evicted, _timestamp = self._last_alert.popitem(last=False)
            self._alert_history.pop(evicted, None)
        self._last_alert[key] = now
        self._last_alert.move_to_end(key)
        history = self._alert_history.get(key)
        if history is None:
            if len(self._alert_history) >= history_limit:
                self._alert_history.popitem(last=False)
            history = deque(maxlen=5)
            self._alert_history[key] = history
        history.append(now)
        self._alert_history.move_to_end(key)
        return True

    def _cleanup(self, now: float) -> None:
        if now - self._last_cleanup < 5:
            return
        self._last_cleanup = now
        for key, window in tuple(self._windows.items()):
            config = self._rules[key[0]]
            self._prune(window, now - config.window_seconds)
            if not window:
                self._windows.pop(key, None)
        for key, timestamp in tuple(self._last_alert.items()):
            config = self._rules.get(key[0])
            if config is not None and now - timestamp > config.cooldown_seconds * 2 + 60:
                self._last_alert.pop(key, None)
                self._alert_history.pop(key, None)

    def _detection(
        self,
        rule_id: str,
        source_ip: str,
        destination_ip: str | None,
        protocol: str | None,
        fields: dict,
    ) -> Detection:
        config = self._rules[rule_id]
        category = next(item[3] for item in _RULE_METADATA if item[0] == rule_id)
        base = _SEVERITY_BASE[config.severity]
        observed = fields.get("observed", fields.get("query_length", fields.get("max_label_length", config.threshold)))
        ratio = max(0.0, float(observed or 0) / config.threshold)
        strength = min(15, round(ratio * 5))
        history = self._alert_history.get((rule_id, source_ip), ())
        recurrence = min(12, max(0, len(history) - 1) * 3)
        score = min(100, base + strength + recurrence)
        factors = [f"{config.severity} severity ({base})", f"evidence ratio contribution (+{strength})"]
        if recurrence:
            factors.append(f"recent repeat observations (+{recurrence})")
        return Detection(
            category=category,
            severity=config.severity,
            description=config.name,
            source_ip=source_ip,
            evidence=f"{fields.get('metric', 'DNS metadata')}: observed {observed}; threshold {config.threshold} in {config.window_seconds:g}s",
            rule_id=rule_id,
            destination_ip=destination_ip,
            protocol=protocol,
            evidence_fields=fields,
            risk_score=score,
            risk_explanation="; ".join(factors),
        )
