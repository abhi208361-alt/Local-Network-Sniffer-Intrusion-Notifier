import json
from datetime import datetime, timedelta, timezone
import time

from fastapi.testclient import TestClient
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select
from starlette.websockets import WebSocketDisconnect

from sniffer.api import create_app
from sniffer.db import make_session_factory, run_migrations
from sniffer.discovery import DeviceDiscovery
from sniffer.models import (
    AuditRecord,
    Device,
    IncidentTimeline,
    PacketMetadata,
    SecurityEvent,
    ThreatMatch,
)


def _packet(source: str, destination: str, observed_at: datetime, protocol: str = "TCP") -> PacketMetadata:
    return PacketMetadata(
        observed_at=observed_at,
        source_ip=source,
        destination_ip=destination,
        source_port=50000,
        destination_port=443,
        protocol=protocol,
        packet_length=100,
        tcp_flags="S" if protocol == "TCP" else None,
        interface="test0",
    )


def test_additive_soc_migration_keeps_existing_stage_four_data(tmp_path):
    database = tmp_path / "soc-migration.db"
    sessions = make_session_factory(f"sqlite:///{database}")
    run_migrations(sessions.kw["bind"])
    with sessions() as session:
        session.add(PacketMetadata(
            source_ip="192.0.2.90",
            destination_ip="198.51.100.90",
            protocol="UDP",
            packet_length=77,
        ))
        session.commit()

    run_migrations(sessions.kw["bind"])

    inspector = inspect(sessions.kw["bind"])
    assert {
        "incidents", "incident_timeline", "threat_indicators", "threat_matches",
        "report_jobs", "audit_records",
    } <= set(inspector.get_table_names())
    with sessions() as session:
        packet = session.scalar(select(PacketMetadata))
        assert packet.source_ip == "192.0.2.90" and packet.packet_length == 77
    config = Config("alembic.ini")
    config.set_main_option(
        "sqlalchemy.url",
        sessions.kw["bind"].url.render_as_string(hide_password=False).replace("%", "%%"),
    )
    command.check(config)


def test_soc_summary_uses_real_persisted_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(DeviceDiscovery, "start", lambda _self: None)
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'soc-summary.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        now = datetime.now(timezone.utc)
        with sessions() as session:
            session.add_all([
                Device(ip_address="192.0.2.1", trust_state="trusted", trusted=True),
                Device(ip_address="192.0.2.2", trust_state="unclassified", trusted=False),
                SecurityEvent(category="test", severity="critical", description="active"),
                SecurityEvent(category="test", severity="high", description="acknowledged", acknowledged=True),
                _packet("192.0.2.1", "198.51.100.1", now),
            ])
            session.commit()
        summary = client.get("/api/soc/summary").json()
        assert summary["kpis"]["observed_events"] == 2
        assert summary["kpis"]["active_detections"] == 1
        assert summary["kpis"]["critical_detections"] == 1
        assert summary["kpis"]["high_detections"] == 0
        assert summary["kpis"]["observed_devices"] == 2
        assert summary["kpis"]["trusted_devices"] == 1
        assert summary["kpis"]["unclassified_devices"] == 1
        assert summary["kpis"]["traffic_packets"] == 1
        assert summary["kpis"]["traffic_bytes"] == 100
        assert summary["kpis"]["enabled_rules"] == 9
        assert client.get("/api/soc/summary?minutes=1").status_code == 422


def test_traffic_analytics_and_profiles_aggregate_in_sql(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'analytics.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        now = datetime.now(timezone.utc)
        with sessions() as session:
            session.add_all([
                _packet("192.0.2.10", "198.51.100.1", now, "TCP"),
                _packet("192.0.2.10", "198.51.100.2", now, "TCP"),
                _packet("192.0.2.11", "198.51.100.1", now, "UDP"),
            ])
            session.commit()
        analytics = client.get("/api/analytics/traffic", params={"minutes": 60, "bucket_minutes": 5})
        assert analytics.status_code == 200
        result = analytics.json()
        assert result["total_packets"] == 3 and result["total_bytes"] == 300
        assert {item["protocol"]: item["packets"] for item in result["protocols"]} == {"TCP": 2, "UDP": 1}
        assert result["top_sources"][0] == {"ip": "192.0.2.10", "packets": 2, "bytes": 200}
        assert result["timeline"][0]["packets"] == 3
        assert result["timeline"][0]["packets_per_second"] == 0.01
        assert result["timeline"][0]["bytes_per_second"] == 1.0
        assert client.get("/api/analytics/protocols").json()["protocols"]
        assert client.get("/api/analytics/sources").json()["sources"]
        assert client.get("/api/analytics/destinations").json()["destinations"]
        assert client.get("/api/analytics/interfaces").json()["interfaces"]
        assert client.get("/api/analytics/devices/99999999/traffic").status_code == 404
        start = (now - timedelta(minutes=10)).isoformat()
        end = (now + timedelta(minutes=1)).isoformat()
        assert client.get("/api/analytics/traffic", params={"since": start, "until": end}).status_code == 200
        assert client.get("/api/analytics/traffic", params={"since": start}).status_code == 422
        profiles = client.get("/api/analytics/profiles").json()["profiles"]
        assert profiles[0]["source_ip"] == "192.0.2.10"
        assert profiles[0]["packets"] == 2
        assert profiles[0]["common_protocols"] == [{"protocol": "TCP", "packets": 2}]
        assert client.get("/api/analytics/traffic?minutes=10080&bucket_minutes=1").status_code == 422


def test_device_behavior_compares_equal_historical_windows(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'behavior.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        now = datetime.now(timezone.utc)
        with sessions() as session:
            device = Device(ip_address="192.0.2.44", ipv4_address="192.0.2.44")
            session.add(device)
            session.flush()
            session.add_all([
                *[_packet("192.0.2.44", "198.51.100.1", now - timedelta(minutes=90)) for _ in range(5)],
                *[_packet("192.0.2.44", "203.0.113.7", now - timedelta(minutes=10)) for _ in range(20)],
            ])
            session.commit()
            device_id = device.id
        response = client.get(f"/api/analytics/devices/{device_id}?hours=1")
        assert response.status_code == 200
        result = response.json()
        assert result["current"]["packets"] == 20
        assert result["baseline"]["packets"] == 5
        assert {item["indicator"] for item in result["indicators"]} == {
            "traffic_volume_increase", "new_destinations",
        }


def test_incident_lifecycle_associations_and_append_only_timeline(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'incidents.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        with sessions() as session:
            event = SecurityEvent(
                category="indicator", severity="high", description="Observed SYN rate threshold",
                source_ip="192.0.2.15",
            )
            device = Device(ip_address="192.0.2.15")
            session.add_all([event, device])
            session.commit()
            event_id, device_id = event.id, device.id
        created = client.post("/api/incidents", json={
            "title": "Investigate elevated traffic",
            "description": "Correlate passive observations",
            "severity": "high",
            "priority": "urgent",
            "event_ids": [event_id],
            "device_ids": [device_id],
        })
        assert created.status_code == 201
        incident_id = created.json()["id"]
        assert created.json()["event_ids"] == [event_id]
        assert created.json()["device_ids"] == [device_id]
        assert client.post(f"/api/incidents/{incident_id}/events", json={"record_id": event_id}).status_code == 409
        assert client.post(f"/api/incidents/{incident_id}/status", json={"status": "CLOSED"}).status_code == 409
        assert client.post(f"/api/incidents/{incident_id}/status", json={"status": "INVESTIGATING"}).status_code == 200
        assert client.post(f"/api/incidents/{incident_id}/evidence", json={
            "source_type": "event", "source_id": event_id, "details": "Initial detection evidence",
        }).status_code == 201
        assert client.post(f"/api/incidents/{incident_id}/notes", json={"note": "Analyst review pending"}).status_code == 201
        timeline = client.get(f"/api/incidents/{incident_id}/timeline").json()
        assert [item["action"] for item in timeline] == [
            "incident_created", "status_changed", "evidence_added", "analyst_note_added",
        ]
        detail = client.get(f"/api/incidents/{incident_id}").json()
        assert detail["detections"][0]["id"] == event_id
        assert detail["evidence"][0]["source_type"] == "event"
        with sessions() as session:
            count = session.query(IncidentTimeline).filter_by(incident_id=incident_id).count()
            audits = session.query(AuditRecord).filter_by(resource_type="incident").count()
            assert count == 4 and audits >= 4
        assert client.get("/api/incidents", params={"source_ip": "not-an-ip"}).status_code == 422


def test_local_ip_indicators_normalize_match_and_preserve_matches(tmp_path):
    sessions = make_session_factory(f"sqlite:///{tmp_path / 'iocs.db'}")
    app = create_app(sessions)
    with TestClient(app) as client:
        indicator = client.post("/api/threat-indicators", json={
            "indicator_type": "ip",
            "value": "2001:0db8::5",
            "source": "analyst case 12",
            "confidence": 80,
            "severity": "high",
        })
        assert indicator.status_code == 201
        indicator_id = indicator.json()["id"]
        assert indicator.json()["value"] == "2001:db8::5"
        assert client.post("/api/threat-indicators", json={
            "indicator_type": "ip", "value": "2001:db8::5",
        }).status_code == 409
        assert client.post("/api/threat-indicators", json={
            "indicator_type": "domain", "value": "bad_domain",
        }).status_code == 422
        assert client.post("/api/threat-indicators", json={
            "indicator_type": "url", "value": "https://user:pass@example.test/",
        }).status_code == 422
        assert client.post("/api/threat-indicators/import", json={
            "indicators": [
                {"indicator_type": "ip", "value": "2001:db8::5"},
                {"indicator_type": "domain", "value": "example.test"},
            ],
        }).json()["duplicate_count"] == 1

        packet = {
            "source_ip": "2001:db8::5",
            "destination_ip": "2001:db8::6",
            "source_port": 50000,
            "destination_port": 443,
            "source_mac": None,
            "protocol": "TCP",
            "packet_length": 70,
            "tcp_flags": "S",
            "dns_query_length": None,
            "dns_label_count": None,
            "dns_max_label_length": None,
            "interface": "test0",
        }
        app.state.monitor._persist_batch([packet])
        matches = client.get("/api/threat-matches", params={"indicator_id": indicator_id}).json()
        assert len(matches) == 1
        assert matches[0]["matched_field"] == "source_ip"
        assert matches[0]["matched_value"] == "2001:db8::5"
        match_event = client.get("/api/events", params={"rule_id": "threat_indicator_match"}).json()
        assert match_event[0]["severity"] == "high" and match_event[0]["risk_score"] == 0
        assert client.delete(f"/api/threat-indicators/{indicator_id}").json()["historical_matches_preserved"] is True
        assert client.get("/api/threat-matches", params={"indicator_id": indicator_id}).json()
        assert client.get("/api/threat-indicators/export?format=csv").status_code == 200
        assert client.get("/api/security-posture").json()["certification"] is False
        with sessions() as session:
            assert session.query(ThreatMatch).count() == 1


def test_indicator_export_escapes_spreadsheet_formulas(tmp_path):
    app = create_app(make_session_factory(f"sqlite:///{tmp_path / 'ioc-export.db'}"))
    with TestClient(app) as client:
        client.post("/api/threat-indicators", json={
            "indicator_type": "domain",
            "value": "example.test",
            "description": "=HYPERLINK(\"https://example.test\")",
        })
        exported = client.get("/api/threat-indicators/export?format=csv")
        assert exported.status_code == 200
        assert b"'=HYPERLINK" in exported.content


def test_report_jobs_generate_bounded_json_csv_and_pdf(tmp_path):
    app = create_app(make_session_factory(f"sqlite:///{tmp_path / 'reports.db'}"))
    with TestClient(app) as client:
        with app.state.monitor.sessions() as session:
            session.add(SecurityEvent(
                category="test", severity="high", description="=untrusted spreadsheet text",
                source_ip="192.0.2.5",
            ))
            session.commit()

        def wait_for_report(report_id: int):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                report = client.get(f"/api/reports/{report_id}").json()
                if report["status"] in {"completed", "failed"}:
                    return report
                time.sleep(0.02)
            raise AssertionError("report worker did not finish")

        ids = {}
        for output_format in ("json", "csv", "pdf"):
            response = client.post("/api/reports", json={
                "report_type": "detection_summary",
                "output_format": output_format,
                "since": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
                "until": datetime.now(timezone.utc).isoformat(),
            })
            assert response.status_code == 202
            ids[output_format] = response.json()["id"]
        assert all(wait_for_report(report_id)["status"] == "completed" for report_id in ids.values())
        json_response = client.get(f"/api/reports/{ids['json']}/download")
        assert json.loads(json_response.content)["records"][0]["description"] == "=untrusted spreadsheet text"
        csv_response = client.get(f"/api/reports/{ids['csv']}/download")
        assert b"'=untrusted spreadsheet text" in csv_response.content
        pdf_response = client.get(f"/api/reports/{ids['pdf']}/download")
        assert pdf_response.content.startswith(b"%PDF-1.4")
        assert client.get("/api/reports").json()
        assert client.post("/api/reports", json={
            "report_type": "unsupported",
            "output_format": "json",
        }).status_code == 422


def test_websocket_rejects_untrusted_origin_and_accepts_local_origin(tmp_path):
    app = create_app(make_session_factory(f"sqlite:///{tmp_path / 'ws-origin.db'}"))
    with TestClient(app) as client:
        try:
            with client.websocket_connect(
                "/api/ws/alerts",
                headers={"origin": "https://attacker.example"},
            ):
                raise AssertionError("untrusted browser origin should not be accepted")
        except WebSocketDisconnect as exc:
            assert exc.code == 1008
        with client.websocket_connect(
            "/api/ws/alerts",
            headers={"origin": "http://127.0.0.1:5173"},
        ) as websocket:
            assert websocket.receive_json() == {"type": "connected"}


def test_audit_and_security_posture_api_are_read_only_and_non_certifying(tmp_path):
    app = create_app(make_session_factory(f"sqlite:///{tmp_path / 'audit.db'}"))
    with TestClient(app) as client:
        assert client.post("/api/incidents", json={"title": "Audit test"}).status_code == 201
        records = client.get("/api/audit", params={"resource_type": "incident"}).json()
        assert records and records[0]["action"] == "incident_created"
        assert client.delete(f"/api/audit/{records[0]['id']}").status_code == 405
        posture = client.get("/api/security-posture").json()
        assert posture["certification"] is False
        assert any(control["status"] == "missing" for control in posture["controls"])
