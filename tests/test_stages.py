import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text

from sniffer.api import create_app
from sniffer.capture import CaptureEngine
from sniffer.db import cleanup_retention, make_session_factory, run_migrations
from sniffer.db_ops import backup_database, restore_database
from sniffer.detection import TrafficAnalyzer
from sniffer.discovery import DeviceDiscovery, DeviceObservation, parse_windows_neighbors
from sniffer.models import (
    DetectionExclusion,
    DetectionRule,
    Device,
    DeviceHistory,
    PacketMetadata,
    SecurityEvent,
    SuppressionAudit,
)
from sniffer.persistence import PersistenceQueue


def test_additive_migration_preserves_legacy_rows_and_creates_backup(tmp_path):
    database = tmp_path / "legacy.db"
    engine = create_engine(f"sqlite:///{database}")
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE packet_metadata "
            "(id INTEGER PRIMARY KEY, source_ip VARCHAR(45), protocol VARCHAR(12), packet_length INTEGER)"
        ))
        connection.execute(text(
            "INSERT INTO packet_metadata (id, source_ip, protocol, packet_length) "
            "VALUES (7, '192.0.2.77', 'TCP', 60)"
        ))

    run_migrations(engine)

    with engine.connect() as connection:
        row = connection.execute(text(
            "SELECT id, source_ip, protocol, packet_length, dns_query_length "
            "FROM packet_metadata WHERE id=7"
        )).one()
        assert row == (7, "192.0.2.77", "TCP", 60, None)
        assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0001_additive_baseline"
    backups = list(tmp_path.glob("legacy.db.pre-migration-*.bak"))
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as backup:
        assert backup.execute("SELECT source_ip FROM packet_metadata WHERE id=7").fetchone()[0] == "192.0.2.77"


def test_migration_preserves_trusted_legacy_device_state(tmp_path):
    database = tmp_path / "trusted-legacy.db"
    engine = create_engine(f"sqlite:///{database}")
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE devices (id INTEGER PRIMARY KEY, ip_address VARCHAR(45), "
            "mac_address VARCHAR(17), hostname VARCHAR(255), trusted BOOLEAN, "
            "first_seen DATETIME, last_seen DATETIME)"
        ))
        connection.execute(text(
            "INSERT INTO devices (id, ip_address, trusted, first_seen, last_seen) "
            "VALUES (5, '192.0.2.5', 1, '2025-01-01 00:00:00', '2025-01-02 00:00:00')"
        ))

    run_migrations(engine)

    sessions = make_session_factory(f"sqlite:///{database}")
    with sessions() as session:
        device = session.get(Device, 5)
        assert device.trusted is True
        assert device.trust_state == "trusted"


def test_fresh_alembic_schema_has_no_pending_model_drift(tmp_path):
    database = tmp_path / "fresh.db"
    url = f"sqlite:///{database}"
    engine = create_engine(url)
    run_migrations(engine)
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    command.check(config)


def test_retention_is_disabled_by_default_and_removes_only_expired_rows(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'retention.db'}")
    run_migrations(sessions.kw["bind"])
    from datetime import datetime, timedelta, timezone

    with sessions() as session:
        session.add_all([
            PacketMetadata(protocol="TCP", packet_length=60, observed_at=datetime.now(timezone.utc) - timedelta(days=60)),
            PacketMetadata(protocol="UDP", packet_length=80),
            SecurityEvent(category="old", severity="low", description="old", created_at=datetime.now(timezone.utc) - timedelta(days=60)),
            SecurityEvent(category="new", severity="low", description="new"),
        ])
        session.commit()
    assert cleanup_retention(sessions, 0) == {"packets": 0, "events": 0, "device_history": 0}
    assert cleanup_retention(sessions, 30) == {"packets": 1, "events": 1, "device_history": 0}
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(PacketMetadata)) == 1
        assert session.scalar(select(func.count()).select_from(SecurityEvent)) == 1


def test_database_backup_and_restore_are_integrity_checked(tmp_path):
    database = tmp_path / "restore.db"
    url = f"sqlite:///{database}"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE sample (value TEXT)")
        connection.execute("INSERT INTO sample VALUES ('before')")
    backup = backup_database(url, tmp_path / "saved.db")
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE sample SET value='after'")

    restore_database(url, backup)

    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT value FROM sample").fetchone()[0] == "before"
    assert list(tmp_path.glob("restore.db.pre-restore-*.bak"))


def test_persistence_queue_is_bounded_counts_drops_and_drains():
    processing = Event()
    release = Event()
    seen = []

    def process(item):
        if item["value"] == 1:
            processing.set()
            release.wait(timeout=2)
        seen.append(item["value"])

    worker = PersistenceQueue(process, maxsize=1)
    worker.start()
    assert worker.submit({"value": 1})
    assert processing.wait(timeout=2)
    assert worker.submit({"value": 2})
    assert not worker.submit({"value": 3})
    assert worker.dropped == 1
    release.set()
    assert worker.stop(timeout=2)
    assert seen == [1, 2]
    assert worker.queue_depth == 0


def test_persistence_queue_batches_records_and_reports_failed_writes():
    batches = []
    batch_ready = Event()
    batcher = PersistenceQueue(
        process_batch=lambda items: (batches.append([item["value"] for item in items]), batch_ready.set()),
        batch_size=8,
        batch_wait_seconds=0.05,
    )
    batcher.start()
    for value in range(6):
        assert batcher.submit({"value": value})
    assert batch_ready.wait(timeout=2)
    assert batches == [[0, 1, 2, 3, 4, 5]]
    assert batcher.stop(timeout=2)
    assert batcher.processed_records == 6 and batcher.processed_batches == 1

    failed = PersistenceQueue(lambda _item: (_ for _ in ()).throw(RuntimeError("database unavailable")))
    failed.start()
    assert failed.submit({"value": 1})
    assert failed.stop(timeout=2)
    assert failed.failed == 1 and failed.last_error == "database unavailable"


def test_analyzer_handles_concurrent_sources_with_bounded_state():
    analyzer = TrafficAnalyzer(udp_threshold=10000, max_sources=12, max_events_per_window=32)

    def observe(index):
        source = f"192.0.2.{index % 20 + 1}"
        for _timestamp in range(50):
            analyzer.observe({"source_ip": source, "protocol": "UDP"})

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(observe, range(16)))
    assert len(analyzer._windows) <= 12
    assert all(len(window) <= 32 for window in analyzer._windows.values())


def test_capture_worker_can_stop_and_restart(monkeypatch):
    import scapy.all

    class FakeSniffer:
        def __init__(self, **_kwargs):
            self.running = False

        def start(self):
            self.running = True

        def stop(self):
            self.running = False

    monkeypatch.setattr(scapy.all, "AsyncSniffer", FakeSniffer)
    capture = CaptureEngine()
    capture.start("test0", lambda _metadata: None, authorization_acknowledged=True)
    assert capture.running
    capture.stop()
    assert not capture.running and capture._worker is None
    capture.start("test0", lambda _metadata: None, authorization_acknowledged=True)
    capture.stop()
    assert capture._worker is None


def test_capture_retains_reference_when_shutdown_times_out():
    import pytest

    class StillRunning:
        def join(self, timeout):
            assert timeout == 5

        @staticmethod
        def is_alive():
            return True

    capture = CaptureEngine()
    worker = StillRunning()
    capture._worker = worker
    with pytest.raises(RuntimeError, match="did not stop"):
        capture.stop()
    assert capture._worker is worker


def test_capture_retains_adapter_reference_when_stop_fails():
    import pytest

    class UnstoppableSniffer:
        running = True

        def stop(self):
            raise RuntimeError("adapter refused to stop")

    capture = CaptureEngine()
    sniffer = UnstoppableSniffer()
    capture._sniffer = sniffer
    with pytest.raises(RuntimeError, match="still running"):
        capture.stop()
    assert capture._sniffer is sniffer
    sniffer.running = False
    capture.stop()
    assert capture._sniffer is None


def test_windows_neighbor_parser_supports_ipv4_ipv6_and_missing_mac():
    observations = parse_windows_neighbors(json.dumps([
        {
            "IPAddress": "192.0.2.5",
            "LinkLayerAddress": "00-11-22-33-44-55",
            "InterfaceAlias": "Ethernet",
            "State": "Reachable",
        },
        {
            "IPAddress": "2001:db8::5",
            "LinkLayerAddress": " ",
            "InterfaceAlias": "Ethernet",
            "State": "Stale",
        },
    ]))
    assert observations[0].mac_address == "00:11:22:33:44:55"
    assert observations[1].mac_address is None
    assert observations[1].ip_address == "2001:db8::5"


def test_windows_neighbor_parser_surfaces_invalid_command_output():
    import pytest

    with pytest.raises(ValueError, match="invalid JSON"):
        parse_windows_neighbors("not-json")


def test_device_observations_merge_ip_changes_and_mac_randomization(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'devices.db'}")
    run_migrations(sessions.kw["bind"])
    new_events = []
    discovery = DeviceDiscovery(sessions, new_events.append, system_name="Test")
    discovery._upsert(DeviceObservation("192.0.2.10", "00:11:22:33:44:55", "eth0", "passive_arp"))
    discovery._upsert(DeviceObservation("192.0.2.10", "00:11:22:33:44:66", "eth0", "passive_arp"))
    discovery._upsert(DeviceObservation("192.0.2.11", "00:11:22:33:44:66", "eth0", "neighbor_table"))

    with sessions() as session:
        devices = session.scalars(select(Device)).all()
        history = session.scalars(select(DeviceHistory).order_by(DeviceHistory.id)).all()
        assert len(devices) == 1
        assert devices[0].ip_address == "192.0.2.11"
        assert devices[0].mac_address == "00:11:22:33:44:66"
        assert devices[0].trust_state == "unclassified"
        assert len(history) == 3
        assert history[-1].discovery_source == "neighbor_table"
    assert len(new_events) == 1


def test_same_address_on_separate_known_interfaces_remains_distinct(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'interfaces.db'}")
    run_migrations(sessions.kw["bind"])
    discovery = DeviceDiscovery(sessions, lambda _event: None, system_name="Test")
    discovery._upsert(DeviceObservation("192.0.2.20", "00:11:22:33:44:55", "eth0", "neighbor_table"))
    discovery._upsert(DeviceObservation("192.0.2.20", "00:11:22:33:44:66", "wlan0", "neighbor_table"))
    with sessions() as session:
        rows = session.scalars(select(Device)).all()
        assert len(rows) == 2
        assert {device.network_interface for device in rows} == {"eth0", "wlan0"}


def test_device_history_preserves_trust_state_across_observations(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'trusted-history.db'}")
    run_migrations(sessions.kw["bind"])
    discovery = DeviceDiscovery(sessions, lambda _event: None, system_name="Test")
    discovery._upsert(DeviceObservation(
        "192.0.2.30",
        "00:11:22:33:44:55",
        "eth0",
        "neighbor_table",
        status="stale",
    ))
    with sessions() as session:
        device = session.scalar(select(Device))
        device.trusted = True
        device.trust_state = "trusted"
        session.commit()

    discovery._upsert(DeviceObservation("192.0.2.30", "00:11:22:33:44:55", "eth0", "neighbor_table"))

    with sessions() as session:
        history = session.scalars(select(DeviceHistory).order_by(DeviceHistory.id)).all()
        assert history[-1].trust_state == "trusted"


def test_concurrent_manual_and_passive_observations_create_one_device_event(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'duplicate-observation.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        state = app.state.monitor
        barrier = Barrier(2)

        def manual_observation():
            barrier.wait(timeout=2)
            return client.post("/api/devices", json={"ip_address": "192.0.2.31"})

        def passive_observation():
            barrier.wait(timeout=2)
            state.discovery._upsert(DeviceObservation(
                "192.0.2.31",
                "00:11:22:33:44:55",
                "eth0",
                "passive_arp",
            ))

        with ThreadPoolExecutor(max_workers=2) as pool:
            manual = pool.submit(manual_observation)
            passive = pool.submit(passive_observation)
            assert manual.result(timeout=5).status_code == 200
            passive.result(timeout=5)

    with sessions() as session:
        devices = session.scalars(select(Device).where(Device.ip_address == "192.0.2.31")).all()
        events = session.scalars(
            select(SecurityEvent).where(
                SecurityEvent.category == "new_device",
                SecurityEvent.source_ip == "192.0.2.31",
            )
        ).all()
        assert len(devices) == 1
        assert len(events) == 1


def test_discovery_queue_reports_overflow_and_unsupported_sources(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'unsupported.db'}")
    run_migrations(sessions.kw["bind"])
    discovery = DeviceDiscovery(sessions, lambda _event: None, queue_size=1, system_name="Unsupported")
    observation = DeviceObservation("192.0.2.1", None, None, "passive_arp")
    assert discovery.submit(observation)
    assert not discovery.submit(observation)
    assert discovery.dropped_observations == 1
    discovery._poll_neighbors()
    assert discovery.source_errors["neighbor_table"] == 1
    assert "unsupported platform" in discovery.last_error


def test_detection_rules_include_destination_and_protocol_volume_with_explainable_risk():
    analyzer = TrafficAnalyzer(max_sources=100)
    analyzer.configure_rule("destination_concentration", threshold=2, cooldown_seconds=0)
    analyzer.configure_rule("protocol_volume", threshold=2, cooldown_seconds=0)
    first = analyzer.observe({
        "source_ip": "192.0.2.1",
        "destination_ip": "198.51.100.10",
        "protocol": "UDP",
    }, now=1)
    second = analyzer.observe({
        "source_ip": "192.0.2.1",
        "destination_ip": "198.51.100.10",
        "protocol": "UDP",
    }, now=2)
    categories = {item.category for item in first + second}
    assert "destination_traffic_concentration" in categories
    assert "protocol_volume_anomaly" in categories
    detection = next(item for item in second if item.rule_id == "protocol_volume")
    assert 0 <= detection.risk_score <= 100
    assert "severity" in detection.risk_explanation and "evidence ratio" in detection.risk_explanation


def test_detection_configuration_and_false_positive_api_are_persistent(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'rules.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        rules = client.get("/api/detection-rules")
        assert rules.status_code == 200 and len(rules.json()) == 9
        changed = client.patch(
            "/api/detection-rules/udp_rate",
            json={"enabled": False, "threshold": 17, "window_seconds": 3, "cooldown_seconds": 12},
        )
        assert changed.status_code == 200
        assert changed.json()["threshold"] == 17 and changed.json()["enabled"] is False
        created = client.post("/api/devices", json={"ip_address": "192.0.2.123"})
        assert created.status_code == 200
        event = client.get("/api/events", params={"source_ip": "192.0.2.123"}).json()[0]
        result = client.patch(
            f"/api/events/{event['id']}/false-positive",
            json={"false_positive": True, "notes": "Expected lab device"},
        )
        assert result.status_code == 200
        assert result.json()["false_positive"] is True
        assert result.json()["acknowledged"] is True
        exclusion = client.post("/api/detection-exclusions", json={
            "source_ip": "192.0.2.123",
            "rule_id": "udp_rate",
            "duration_minutes": 5,
            "reason": "Authorized test endpoint",
        })
        assert exclusion.status_code == 201
        assert client.get("/api/detection-exclusions").json()[0]["rule_id"] == "udp_rate"
        assert client.patch("/api/detection-rules/udp_rate", json={
            "enabled": True,
            "threshold": 1,
            "cooldown_seconds": 0,
        }).status_code == 200
        app.state.monitor._persist_batch([{
            "source_ip": "192.0.2.123",
            "destination_ip": "198.51.100.1",
            "source_port": 50000,
            "destination_port": 53,
            "protocol": "UDP",
            "packet_length": 70,
            "tcp_flags": None,
            "dns_query_length": None,
            "dns_label_count": None,
            "dns_max_label_length": None,
            "interface": "test0",
        }])
        assert client.get("/api/events", params={"rule_id": "udp_rate", "source_ip": "192.0.2.123"}).json() == []
        assert client.delete(f"/api/detection-exclusions/{exclusion.json()['id']}").status_code == 200
        app.state.monitor._persist_batch([{
            "source_ip": "192.0.2.123",
            "destination_ip": "198.51.100.1",
            "source_port": 50000,
            "destination_port": 53,
            "protocol": "UDP",
            "packet_length": 70,
            "tcp_flags": None,
            "dns_query_length": None,
            "dns_label_count": None,
            "dns_max_label_length": None,
            "interface": "test0",
        }])
        assert len(client.get("/api/events", params={"rule_id": "udp_rate", "source_ip": "192.0.2.123"}).json()) == 1
        stats = client.get("/api/detection-stats")
        assert stats.status_code == 200
    with sessions() as session:
        rule = session.get(DetectionRule, "udp_rate")
        assert rule.threshold == 1 and rule.enabled is True
        assert session.scalar(select(func.count()).select_from(DetectionExclusion)) == 0
        assert session.scalar(select(func.count()).select_from(SuppressionAudit)) == 4


def test_legacy_detection_rule_settings_are_adopted(tmp_path):
    database = tmp_path / "legacy-rules.db"
    engine = create_engine(f"sqlite:///{database}")
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE detection_rules (name VARCHAR(64) PRIMARY KEY, threshold INTEGER, "
            "window_seconds INTEGER, enabled BOOLEAN, updated_at DATETIME)"
        ))
        connection.execute(text(
            "INSERT INTO detection_rules (name, threshold, window_seconds, enabled, updated_at) "
            "VALUES ('potential_flooding', 4, 5, 0, '2025-01-01 00:00:00')"
        ))
    app = create_app(make_session_factory(f"sqlite:///{database}"))
    with TestClient(app) as client:
        syn_rule = next(rule for rule in client.get("/api/detection-rules").json() if rule["rule_id"] == "syn_rate")
        assert syn_rule["threshold"] == 4
        assert syn_rule["window_seconds"] == 5
        assert syn_rule["enabled"] is False


def test_detection_notification_is_sent_after_its_event_is_persisted(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'detection-ws.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        state = app.state.monitor
        state.analyzer.configure_rule("syn_rate", threshold=1, cooldown_seconds=0)
        metadata = {
            "source_ip": "192.0.2.70",
            "destination_ip": "198.51.100.70",
            "source_port": 50000,
            "destination_port": 443,
            "source_mac": None,
            "protocol": "TCP",
            "packet_length": 60,
            "tcp_flags": "S",
            "dns_query_length": None,
            "dns_label_count": None,
            "dns_max_label_length": None,
            "interface": "test0",
        }
        with client.websocket_connect("/api/ws/alerts") as websocket:
            assert websocket.receive_json() == {"type": "connected"}
            state.ingest(metadata)
            message = websocket.receive_json()
            while message["type"] == "event" and message["event"]["rule_id"] != "syn_rate":
                message = websocket.receive_json()
            assert message["type"] == "event"
            assert message["event"]["rule_id"] == "syn_rate"
            stored = client.get("/api/events", params={"rule_id": "syn_rate"}).json()
            assert stored and stored[0]["id"] == message["event"]["id"]
