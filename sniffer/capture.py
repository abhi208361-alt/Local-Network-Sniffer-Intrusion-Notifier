from __future__ import annotations

from queue import Empty, Full, Queue
from threading import Event, Thread
from typing import Callable


def parse_packet(packet, interface: str | None = None) -> dict | None:
    """Extract headers and lengths only; packet payloads are never returned or persisted."""
    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.l2 import ARP
    except ImportError as exc:
        raise RuntimeError("Scapy is required for packet capture") from exc

    metadata = {
        "source_ip": None,
        "destination_ip": None,
        "source_port": None,
        "destination_port": None,
        "protocol": "OTHER",
        "packet_length": len(packet),
        "tcp_flags": None,
        "interface": interface,
    }
    if packet.haslayer(IP):
        ip_packet = packet[IP]
        metadata["source_ip"] = ip_packet.src
        metadata["destination_ip"] = ip_packet.dst
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            metadata.update(
                protocol="TCP",
                source_port=int(tcp.sport),
                destination_port=int(tcp.dport),
                tcp_flags=str(tcp.flags),
            )
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            metadata.update(protocol="UDP", source_port=int(udp.sport), destination_port=int(udp.dport))
        elif packet.haslayer(ICMP):
            metadata["protocol"] = "ICMP"
    elif packet.haslayer(ARP):
        arp = packet[ARP]
        metadata.update(protocol="ARP", source_ip=arp.psrc or None, destination_ip=arp.pdst or None)
    else:
        return None
    return metadata


class CaptureEngine:
    """Scapy adapter with a bounded metadata queue and an explicit authorization gate."""

    def __init__(self, queue_size: int = 1024) -> None:
        if queue_size < 1:
            raise ValueError("queue_size must be positive")
        self._queue: Queue = Queue(maxsize=queue_size)
        self._stop = Event()
        self._sniffer = None
        self._worker: Thread | None = None
        self._interface: str | None = None
        self.dropped_packets = 0

    @property
    def running(self) -> bool:
        return self._sniffer is not None and bool(self._sniffer.running)

    @property
    def interface(self) -> str | None:
        return self._interface

    def start(self, interface: str, callback: Callable[[dict], None], authorization_acknowledged: bool) -> None:
        if not authorization_acknowledged:
            raise PermissionError("Confirm that you are authorized to monitor this network")
        if self.running:
            raise RuntimeError("Capture is already running")
        try:
            from scapy.all import AsyncSniffer
        except ImportError as exc:
            raise RuntimeError("Scapy is required for packet capture") from exc
        self._interface = interface
        self._stop.clear()
        self._worker = Thread(target=self._consume, args=(callback,), daemon=True, name="sniffer-metadata")
        self._worker.start()
        try:
            self._sniffer = AsyncSniffer(
                iface=interface,
                store=False,
                prn=lambda packet: self._enqueue(packet, interface),
            )
            self._sniffer.start()
        except Exception:
            self._stop.set()
            if self._worker is not None:
                self._worker.join(timeout=2)
                self._worker = None
            self._interface = None
            self._sniffer = None
            raise

    def stop(self) -> None:
        sniffer = self._sniffer
        try:
            if sniffer is not None and sniffer.running:
                sniffer.stop()
        finally:
            self._sniffer = None
            self._stop.set()
            self._interface = None
            if self._worker is not None:
                self._worker.join(timeout=2)
                self._worker = None

    def _enqueue(self, packet, interface: str) -> None:
        try:
            metadata = parse_packet(packet, interface)
        except Exception:
            return
        if metadata is None:
            return
        try:
            self._queue.put_nowait(metadata)
        except Full:
            self.dropped_packets += 1

    def _consume(self, callback: Callable[[dict], None]) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                metadata = self._queue.get(timeout=0.1)
            except Empty:
                continue
            try:
                callback(metadata)
            except Exception:
                continue
            finally:
                self._queue.task_done()
