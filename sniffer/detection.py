from collections import OrderedDict, deque
from dataclasses import dataclass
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
        window_seconds: float = 10.0,
        cooldown_seconds: float = 30.0,
        max_sources: int = 4096,
    ) -> None:
        if min(syn_threshold, scan_threshold, max_sources) < 1 or window_seconds <= 0 or cooldown_seconds < 0:
            raise ValueError("thresholds and windows must be positive")
        self.syn_threshold = syn_threshold
        self.scan_threshold = scan_threshold
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self.max_sources = max_sources
        self._syn: OrderedDict[str, deque[float]] = OrderedDict()
        self._ports: OrderedDict[str, deque[tuple[float, int]]] = OrderedDict()
        self._last_alert: OrderedDict[tuple[str, str], float] = OrderedDict()

    def observe(self, packet: dict, now: float | None = None) -> list[Detection]:
        source_ip = packet.get("source_ip")
        if not source_ip:
            return []
        current = monotonic() if now is None else now
        detections = []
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
        events = windows.get(source_ip)
        if events is None:
            if len(windows) >= self.max_sources:
                windows.popitem(last=False)
            events = deque()
            windows[source_ip] = events
        else:
            windows.move_to_end(source_ip)
        return events
