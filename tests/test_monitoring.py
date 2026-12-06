from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from fastapi.testclient import TestClient

from sniffer.api import create_app
from sniffer.capture import CaptureEngine, parse_packet
from sniffer.db import make_session_factory
from sniffer.detection import TrafficAnalyzer


def test_syn_rate_detection_uses_window_and_cooldown():
    analyzer = TrafficAnalyzer(syn_threshold=2, scan_threshold=10, window_seconds=5, cooldown_seconds=10)
    packet = {"source_ip": "192.0.2.10", "protocol": "TCP", "tcp_flags": "S"}

    assert analyzer.observe(packet, now=1) == []
    assert analyzer.observe(packet, now=2)[0].category == "potential_flooding"
    assert analyzer.observe(packet, now=3) == []
    assert analyzer.observe(packet, now=12) == []
    assert analyzer.observe(packet, now=13)[0].category == "potential_flooding"


def test_port_scan_indicator_counts_distinct_ports_and_expires_old_entries():
    analyzer = TrafficAnalyzer(syn_threshold=100, scan_threshold=2, window_seconds=5)
    assert analyzer.observe(
        {"source_ip": "192.0.2.11", "protocol": "TCP", "destination_port": 22}, now=1
    ) == []
    detection = analyzer.observe(
        {"source_ip": "192.0.2.11", "protocol": "TCP", "destination_port": 443}, now=2
    )
    assert detection[0].category == "port_scan_indicator"

    other = TrafficAnalyzer(syn_threshold=100, scan_threshold=2, window_seconds=5)
    other.observe({"source_ip": "192.0.2.12", "protocol": "TCP", "destination_port": 22}, now=1)
    assert other.observe(
        {"source_ip": "192.0.2.12", "protocol": "TCP", "destination_port": 443}, now=7
    ) == []


def test_packet_parser_returns_only_metadata():
    packet = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=1234, dport=443, flags="S")
    packet = packet / b"private-payload"
    metadata = parse_packet(packet, "test0")

    assert metadata == {
        "source_ip": "192.0.2.1",
        "destination_ip": "192.0.2.2",
        "source_port": 1234,
        "destination_port": 443,
        "protocol": "TCP",
        "packet_length": len(packet),
        "tcp_flags": "S",
        "interface": "test0",
    }
    assert "private-payload" not in repr(metadata)


def test_udp_packet_parser():
    packet = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=5000, dport=53)
    metadata = parse_packet(packet)
    assert metadata["protocol"] == "UDP"
    assert metadata["destination_port"] == 53


def test_capture_requires_authorization_before_starting():
    engine = CaptureEngine()
    try:
        engine.start("test0", lambda _: None, authorization_acknowledged=False)
    except PermissionError as exc:
        assert "authorized" in str(exc)
    else:
        raise AssertionError("capture must require explicit authorization")


def test_api_persists_inventory_and_new_device_event(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'test.db'}")
    app = create_app(sessions)

    with TestClient(app) as client:
        created = client.post(
            "/api/devices",
            json={"ip_address": "192.0.2.20", "mac_address": "AA:BB:CC:DD:EE:FF", "hostname": "lab-host"},
        )
        assert created.status_code == 200
        device_id = created.json()["id"]
        assert created.json()["trusted"] is False
        assert client.get("/api/devices").json()[0]["ip_address"] == "192.0.2.20"
        assert client.get("/api/events").json()[0]["category"] == "new_device"
        assert client.patch(f"/api/devices/{device_id}/trust?trusted=true").json()["trusted"] is True
        assert client.get("/api/devices").json()[0]["trusted"] is True


def test_api_rejects_invalid_ip_and_acknowledges_events(tmp_path):
    app = create_app(make_session_factory(f"sqlite:///{tmp_path / 'api.db'}"))
    with TestClient(app) as client:
        assert client.post("/api/devices", json={"ip_address": "not-an-ip"}).status_code == 422
        event = client.post(
            "/api/devices",
            json={"ip_address": "198.51.100.10"},
        )
        event_id = client.get("/api/events").json()[0]["id"]
        assert event.status_code == 200
        assert client.patch(f"/api/events/{event_id}/acknowledge").json()["acknowledged"] is True
        assert client.get("/api/health").json() == {"status": "ok", "database": "ok"}


def test_icmp_and_arp_packet_protocols_are_recognized():
    from scapy.layers.inet import ICMP
    from scapy.layers.l2 import ARP

    assert parse_packet(IP(src="192.0.2.1", dst="192.0.2.2") / ICMP())["protocol"] == "ICMP"
    assert parse_packet(ARP(psrc="192.0.2.3", pdst="192.0.2.4"))["protocol"] == "ARP"
