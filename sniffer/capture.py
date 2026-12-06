from __future__ import annotations

from queue import Empty, Full, Queue
from threading import Event, Lock, Thread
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
        "source_mac": None,
        "protocol": "OTHER",
        "packet_length": len(packet),
        "tcp_flags": None,
        "dns_query_length": None,
        "dns_label_count": None,
        "dns_max_label_length": None,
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
            try:
                from scapy.layers.dns import DNS, DNSQR

                if packet.haslayer(DNS) and packet.haslayer(DNSQR) and int(packet[DNS].qr) == 0:
                    query_name = bytes(packet[DNSQR].qname).rstrip(b".")
                    labels = query_name.split(b".") if query_name else []
                    metadata.update(
                        dns_query_length=len(query_name),
                        dns_label_count=len(labels),
                        dns_max_label_length=max(map(len, labels), default=0),
                    )
            except (TypeError, ValueError):
                pass
        elif packet.haslayer(ICMP):
            metadata["protocol"] = "ICMP"
    elif packet.haslayer(ARP):
        arp = packet[ARP]
        metadata.update(
            protocol="ARP",
            source_ip=arp.psrc or None,
            destination_ip=arp.pdst or None,
            source_mac=(arp.hwsrc or None).lower() if arp.hwsrc else None,
        )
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
        self._lifecycle_lock = Lock()
        self.dropped_packets = 0
        self.error_count = 0
        self.last_error: str | None = None

    @property
    def running(self) -> bool:
        with self._lifecycle_lock:
            return self._sniffer is not None and bool(self._sniffer.running)

    @property
    def interface(self) -> str | None:
        with self._lifecycle_lock:
            return self._interface

    @property
    def worker_running(self) -> bool:
        with self._lifecycle_lock:
            return self._worker is not None and self._worker.is_alive()

    def start(self, interface: str, callback: Callable[[dict], None], authorization_acknowledged: bool) -> None:
        if not authorization_acknowledged:
            raise PermissionError("Confirm that you are authorized to monitor this network")
        try:
            from scapy.all import AsyncSniffer
        except ImportError as exc:
            raise RuntimeError("Scapy is required for packet capture") from exc
        start_error: Exception | None = None
        worker: Thread | None = None
        with self._lifecycle_lock:
            if self._sniffer is not None and bool(self._sniffer.running):
                raise RuntimeError("Capture is already running")
            if self._worker is not None and self._worker.is_alive():
                raise RuntimeError("Capture worker is still shutting down")
            self._worker = None
            self._interface = interface
            self._stop.clear()
            worker = Thread(target=self._consume, args=(callback,), daemon=True, name="sniffer-metadata")
            self._worker = worker
            try:
                worker.start()
                self._sniffer = AsyncSniffer(
                    iface=interface,
                    store=False,
                    prn=lambda packet: self._enqueue(packet, interface),
                )
                self._sniffer.start()
            except Exception as exc:
                self._record_error(exc)
                failed_sniffer = self._sniffer
                if failed_sniffer is not None:
                    try:
                        if failed_sniffer.running:
                            failed_sniffer.stop()
                    except Exception as stop_exc:
                        self._record_error(stop_exc)
                self._stop.set()
                self._sniffer = None
                self._interface = None
                start_error = exc
        if start_error is not None:
            worker.join(timeout=5)
            with self._lifecycle_lock:
                if not worker.is_alive() and self._worker is worker:
                    self._worker = None
            raise RuntimeError("Capture could not start") from start_error

    def stop(self) -> None:
        with self._lifecycle_lock:
            sniffer = self._sniffer
        stop_error: Exception | None = None
        try:
            if sniffer is not None and sniffer.running:
                sniffer.stop()
        except Exception as exc:
            self._record_error(exc)
            stop_error = exc
        finally:
            with self._lifecycle_lock:
                worker = self._worker
                self._stop.set()
        if worker is not None:
            worker.join(timeout=5)
        try:
            sniffer_still_running = sniffer is not None and bool(sniffer.running)
        except Exception as exc:
            self._record_error(exc)
            sniffer_still_running = sniffer is not None
        with self._lifecycle_lock:
            worker_still_running = worker is not None and worker.is_alive()
            if worker is not None and not worker_still_running and self._worker is worker:
                self._worker = None
            if not sniffer_still_running:
                self._sniffer = None
                self._interface = None
        if worker_still_running:
            raise RuntimeError("Capture metadata worker did not stop within five seconds") from stop_error
        if sniffer_still_running:
            raise RuntimeError("Capture adapter is still running after shutdown") from stop_error
        if stop_error is not None:
            raise RuntimeError("Capture stopped with an adapter error") from stop_error

    def _enqueue(self, packet, interface: str) -> None:
        try:
            metadata = parse_packet(packet, interface)
        except Exception as exc:
            self._record_error(exc)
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
            except Exception as exc:
                self._record_error(exc)
                continue
            finally:
                self._queue.task_done()

    def _record_error(self, error: Exception) -> None:
        self.error_count += 1
        self.last_error = str(error)[:500] or error.__class__.__name__
