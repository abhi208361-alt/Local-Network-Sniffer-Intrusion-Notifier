from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.l2 import Ether
from fastapi.testclient import TestClient
import pytest
from types import SimpleNamespace
import socket
from sqlalchemy import create_engine, inspect, text

from sniffer.api import _interfaces, create_app
from sniffer.capture import CaptureEngine, parse_packet
from sniffer.db import make_session_factory, migrate_legacy_packet_metadata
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


def test_analyzer_bounds_source_state():
    analyzer = TrafficAnalyzer(syn_threshold=100, scan_threshold=100, max_sources=2)
    for source in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
        analyzer.observe({"source_ip": source, "protocol": "UDP"}, now=1)
    assert len(analyzer._windows) <= 2
    assert all(rule_id != "tcp_port_scan" for rule_id, _ in analyzer._windows)
    for source in ("192.0.2.1", "192.0.2.2", "192.0.2.3"):
        analyzer.observe({"source_ip": source, "protocol": "TCP", "destination_port": 80}, now=1)
    assert len(analyzer._windows) <= 2
    assert all(rule_id != "syn_rate" for rule_id, _ in analyzer._windows)


def test_analyzer_detects_udp_icmp_dns_and_repeated_connections():
    analyzer = TrafficAnalyzer(
        syn_threshold=100,
        scan_threshold=100,
        udp_threshold=2,
        icmp_threshold=2,
        connection_threshold=2,
        packet_rate_threshold=100,
        dns_query_length_threshold=10,
        window_seconds=5,
    )
    udp = {"source_ip": "192.0.2.30", "protocol": "UDP"}
    assert analyzer.observe(udp, now=1) == []
    assert analyzer.observe(udp, now=2)[0].category == "udp_traffic_anomaly"

    icmp = {"source_ip": "192.0.2.31", "protocol": "ICMP"}
    assert analyzer.observe(icmp, now=1) == []
    assert analyzer.observe(icmp, now=2)[0].category == "icmp_traffic_anomaly"

    dns = {"source_ip": "192.0.2.32", "protocol": "OTHER", "dns_query_length": 11}
    assert analyzer.observe(dns, now=3)[0].category == "suspicious_dns_pattern"
    assert analyzer.observe(dns, now=3) == []

    syn = {
        "source_ip": "192.0.2.33",
        "destination_ip": "192.0.2.1",
        "destination_port": 443,
        "protocol": "TCP",
        "tcp_flags": "S",
    }
    assert analyzer.observe(syn, now=1) == []
    assert any(d.category == "repeated_connection_attempts" for d in analyzer.observe(syn, now=2))


def test_analyzer_bounds_events_per_source_window():
    analyzer = TrafficAnalyzer(max_events_per_window=3, packet_rate_threshold=100)
    for now in range(10):
        analyzer.observe({"source_ip": "192.0.2.1", "protocol": "OTHER"}, now=now)
    assert len(analyzer._windows[("source_traffic_spike", "192.0.2.1")]) == 3


def test_detection_thresholds_load_from_validated_environment(monkeypatch):
    monkeypatch.setenv("SNIFFER_UDP_THRESHOLD", "7")
    monkeypatch.setenv("SNIFFER_DETECTION_WINDOW_SECONDS", "3.5")
    analyzer = TrafficAnalyzer.from_environment()
    assert analyzer.udp_threshold == 7
    assert analyzer.window_seconds == 3.5

    monkeypatch.setenv("SNIFFER_UDP_THRESHOLD", "invalid")
    with pytest.raises(ValueError, match="SNIFFER_UDP_THRESHOLD"):
        TrafficAnalyzer.from_environment()


def test_packet_parser_returns_only_metadata():
    packet = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=1234, dport=443, flags="S")
    packet = packet / b"private-payload"
    metadata = parse_packet(packet, "test0")

    assert metadata == {
        "source_ip": "192.0.2.1",
        "destination_ip": "192.0.2.2",
        "source_port": 1234,
        "destination_port": 443,
        "source_mac": None,
        "protocol": "TCP",
        "packet_length": len(packet),
        "tcp_flags": "S",
        "dns_query_length": None,
        "dns_label_count": None,
        "dns_max_label_length": None,
        "interface": "test0",
    }
    assert "private-payload" not in repr(metadata)


def test_udp_packet_parser():
    packet = IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=5000, dport=53)
    metadata = parse_packet(packet)
    assert metadata["protocol"] == "UDP"
    assert metadata["destination_port"] == 53


def test_dns_parser_keeps_only_query_shape_metadata():
    query = "a" * 52 + ".example.test"
    packet = IP(src="192.0.2.1", dst="192.0.2.53") / UDP(sport=50000, dport=53) / DNS(qd=DNSQR(qname=query))
    metadata = parse_packet(packet)

    assert metadata["dns_query_length"] == len(query)
    assert metadata["dns_label_count"] == 3
    assert metadata["dns_max_label_length"] == 52
    assert "example.test" not in repr(metadata)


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
        assert any(row["ip_address"] == "192.0.2.20" for row in client.get("/api/devices").json())
        assert client.get("/api/events").json()[0]["category"] == "new_device"
        assert client.patch(f"/api/devices/{device_id}/trust?trusted=true").json()["trusted"] is True
        assert client.get(f"/api/devices/{device_id}").json()["trusted"] is True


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
        health = client.get("/api/health").json()
        assert health["status"] == "ok" and health["database"] == "ok"
        assert "database_size_bytes" in health and "persistence" in health


def test_websocket_delivers_persisted_device_events(tmp_path):
    app = create_app(make_session_factory(f"sqlite:///{tmp_path / 'alerts.db'}"))
    with TestClient(app) as client:
        with client.websocket_connect("/api/ws/alerts") as websocket:
            assert websocket.receive_json() == {"type": "connected"}
            response = client.post("/api/devices", json={"ip_address": "192.0.2.41"})
            assert response.status_code == 200
            message = websocket.receive_json()
            assert message["type"] == "event"
            assert message["event"]["category"] == "new_device"
            matching = [
                event for event in client.get("/api/events").json()
                if event["source_ip"] == "192.0.2.41"
            ]
            assert matching[0]["id"] == message["event"]["id"]


def test_legacy_packet_table_gets_optional_dns_columns(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE packet_metadata (id INTEGER PRIMARY KEY)"))

    migrate_legacy_packet_metadata(engine)

    columns = {column["name"] for column in inspect(engine).get_columns("packet_metadata")}
    assert {"dns_query_length", "dns_label_count", "dns_max_label_length"} <= columns


def test_icmp_and_arp_packet_protocols_are_recognized():
    from scapy.layers.inet import ICMP
    from scapy.layers.l2 import ARP

    assert parse_packet(IP(src="192.0.2.1", dst="192.0.2.2") / ICMP())["protocol"] == "ICMP"
    assert parse_packet(ARP(psrc="192.0.2.3", pdst="192.0.2.4"))["protocol"] == "ARP"


def test_interface_listing_returns_ipv4_mac_and_status(monkeypatch):
    import sniffer.api as api

    monkeypatch.setattr(api.psutil, "net_if_addrs", lambda: {
        "lab0": [
            SimpleNamespace(family=socket.AF_INET, address="192.0.2.9"),
            SimpleNamespace(family=api.psutil.AF_LINK, address="02:00:00:00:00:09"),
        ]
    })
    monkeypatch.setattr(api.psutil, "net_if_stats", lambda: {"lab0": SimpleNamespace(isup=True, speed=100)})
    assert _interfaces() == [{
        "name": "lab0",
        "ipv4_address": "192.0.2.9",
        "ipv6_address": None,
        "mac_address": "02:00:00:00:00:09",
        "is_up": True,
        "speed_mbps": 100,
    }]
