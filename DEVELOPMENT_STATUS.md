# Development status and implementation audit

## Stage summary

| Stage | Status | Verified implementation |
|---|---|---|
| 1 — Core engineering and dependency security | PASS | Capture worker lifecycle, bounded asynchronous persistence, UTC serialization, SQLite concurrency settings, and upgraded vulnerable dependencies |
| 2 — Database and persistence | PASS | Alembic additive baseline, legacy-data preservation and backup, batch writes, queue metrics, disabled-by-default retention, backup/restore |
| 3 — Passive discovery and inventory | PARTIAL | Local interfaces, Windows IPv4/IPv6 or Linux neighbor tables, passive ARP, device/history APIs and UI; Windows command execution not live-tested |
| 4 — Evidence-based detection | PARTIAL | Nine configurable rules, bounded windows/cooldowns, exclusions, analyst workflow, risk explanations, APIs and UI; Windows live traffic behavior not tested |
| 5 — SOC dashboard and network intelligence | PARTIAL | Database-backed KPIs, severity and recent-event summaries, reconnecting event dashboard, bounded traffic timelines, and analytics views; not every requested SOC visualization/filter is present |
| 6 — Traffic analytics and behavior | PARTIAL | SQL-backed time aggregates, protocol/address/interface distributions, address-based profiles, equal-window comparisons, and volume/new-destination indicators; advanced configurable behavior rules and broader baselines are not implemented |
| 7 — Incident investigation | PARTIAL | Analyst-created cases, controlled status transitions, detection/device links, evidence references, notes, timelines, and APIs/UI; analyst identity and authorization are unavailable without authentication |
| 8 — Threat intelligence | PARTIAL | Local IOC CRUD, JSON/CSV import/export, IP metadata matching, preserved match history; external feeds and DNS/domain matching are not implemented |
| 9 — Reports, audit, and posture | PARTIAL | Bounded asynchronous JSON/CSV/text-PDF reports, append-only application audit API, and non-certifying control view; PDF is text-only and mappings are not organizational compliance |
| 10 — Hardening and release engineering | PARTIAL | Loopback defaults, untrusted browser WebSocket Origin rejection, bounded workers/health reporting, and dependency checks; no authentication/RBAC, live Windows validation, or formal performance benchmark |

## Confirmed defects and fixes

| Location | Root cause and reproduction | Fix and regression coverage |
|---|---|---|
| `sniffer/capture.py`, `CaptureEngine.stop/start` | Shutdown could clear a live metadata-worker or capture-adapter reference after a stop timeout/error, allowing leaked workers and unsafe restarts. Reproduce with a blocked consumer or an adapter whose `stop()` fails. | Live worker/adapter references remain until confirmed stopped; restarts are rejected during drain; shutdown errors are surfaced. `test_capture_worker_can_stop_and_restart`, `test_capture_retains_reference_when_shutdown_times_out`, and `test_capture_retains_adapter_reference_when_stop_fails` cover the lifecycle. |
| `sniffer/api.py`, packet ingestion / `sniffer/persistence.py` | Each packet was written synchronously in its processing callback, causing one transaction per packet and coupling capture throughput to SQLite. | Capture hands metadata to a bounded queue; a worker batches up to 64 records per transaction and reports drops/write failures. Batch, saturation, and drain tests cover the behavior. |
| `sniffer/db.py`, startup schema update | The original hand-written migration only added three DNS columns, had no versioned revisions or pre-upgrade backup, and could not prepare the expanded schema. | Alembic additively adopts existing tables and creates missing ones; unstamped SQLite databases are backed up before upgrade. Tests verify legacy row preservation, backup contents, fresh schema consistency, and repeatable startup. |
| `sniffer/api.py`, event timestamps / exclusions | SQLite may return timezone-naive datetimes although models declare timezone-aware columns; direct comparisons and serialization were inconsistent. | API serialization normalizes naive database values to UTC; exclusion cache comparisons normalize timestamps. API/event and exclusion tests exercise the persisted path. |
| `sniffer/detection.py`, `TrafficAnalyzer.observe` | Rule windows and cooldown state were not synchronized for concurrent observation and rules were not configurable through persisted API settings. | A lock protects bounded state; per-rule configuration is validated and persisted; cooldown keys include source and rule. Threshold, expiration, configuration, and API tests cover this. |
| `sniffer/discovery.py` and `sniffer/api.py`, device identity upsert | Concurrent manual inventory updates and passive neighbor observations could both see a missing identity and emit duplicate device rows/events. | A shared identity lock serializes API and passive upserts; ambiguous addresses across known interfaces remain separate. `test_concurrent_manual_and_passive_observations_create_one_device_event` covers the race alongside IP/MAC change tests. |
| `sniffer/discovery.py`, device history | Observation and stale-status history entries omitted the device's current trust state, incorrectly recording trusted devices as unclassified. | History rows now copy the current trust state; `test_device_history_preserves_trust_state_across_observations` covers it. |
| `sniffer/api.py`, alert WebSocket origin validation | A browser from an untrusted site could attempt to open the local alert WebSocket, which previously accepted the connection without checking its `Origin`. Reproduce with a WebSocket handshake carrying an unrelated origin. | Reject browser connections whose origin is not in the loopback/configured allowlist; `test_websocket_rejects_untrusted_origin_and_accepts_local_origin` verifies rejection and the local development origin. This is origin validation, not authentication. |

## Implemented behavior

### Stage 1

- Capture remains opt-in, bound to the selected host adapter, and gated by explicit authorization acknowledgement.
- Capture parsing returns packet metadata only; DNS names and packet payloads are never stored. Capture, persistence, discovery, and WebSocket buffers are bounded.
- Capture and database-worker failures, drops, and queue depth are reported. SQLite uses WAL and a busy timeout for local reader/writer overlap.
- Python dependencies are checked with `pip-audit`; FastAPI, Scapy, and pytest were upgraded after audit findings. The local editable project itself is not present on PyPI and is reported as unscanned by `pip-audit`.
- npm production dependency audit reports no vulnerabilities. The requested `--omit=dev` audit does not scan frontend development dependencies.

### Stage 2

- Alembic revision `0001_additive_baseline` creates the current schema and adds missing columns to legacy tables without dropping rows. The migration intentionally has no destructive downgrade.
- Existing unstamped SQLite databases are copied with SQLite's backup API before migration. New installations and repeat startup are supported.
- Packet metadata and associated detections are persisted in the same batched transaction. Persistence capacity is 4,096 records, batches are capped at 64, and queue overflow/write failures are counted.
- Packet, event, and device-history retention is disabled by default. When explicitly enabled, cleanup removes records older than the configured days.
- `sniffer.db_ops` provides integrity-checked backup and restore; restore first saves the current database.

### Stage 3

- Discovery reads local interface address information, Windows `Get-NetNeighbor` IPv4/IPv6 tables, or Linux neighbor tables, and processes ARP observations already captured by Scapy.
- It does not send probes. Device records retain IPv4/IPv6, MAC, interface, source, confidence, trust state, notes, first/last seen, status, and history. Unreliable hostname/vendor values stay empty.
- Search/filter/pagination, device details/history, trust and notes updates, inventory counts, and discovery health are available through the API and inventory UI.
- Neighbor-table state and capture visibility are incomplete snapshots; a stale observation is not proof that a device is offline or hostile.

### Stage 4

- Rule IDs: `syn_rate`, `tcp_port_scan`, `repeated_connections`, `udp_rate`, `icmp_rate`, `dns_metadata`, `source_traffic_spike`, `destination_concentration`, and `protocol_volume`.
- Each rule has a persisted enabled state, threshold, window, severity, and cooldown. Window state and cooldowns are bounded and keyed by rule and source.
- Detections preserve source/destination/protocol and structured evidence. DNS evidence contains only query-shape metrics, not names.
- Events support filters, acknowledgement, false-positive classification, notes, statistics, and evidence display. Temporary source/rule exclusions expire and suppression actions are audited.
- Risk scores are deterministic heuristics with explicit severity, evidence-ratio, and repeat-observation factors; they are not machine-learning confidence.
- Rule configuration, event workflow, trend counts, and active exclusion management are available in the frontend.

### Stages 5–10

- The dashboard and analytics endpoints aggregate actual persisted rows. Traffic timelines are time-bounded and limited to 2,016 buckets; profiles are keyed by source IP and explicitly do not represent user identity.
- Device comparisons use equal-duration current and preceding windows and currently report traffic-volume increases and new destinations. These are heuristic observations, not proof of compromise; broader configurable behavioral rules are not implemented.
- Incidents are created by an analyst, not automatically from detections. Status/activity records, notes, evidence references, and detection/device associations persist in SQLite. There is no authenticated user identity or role-based authorization.
- Local IOC records are normalized and deduplicated. Matching is limited to enabled, unexpired IP indicators against observed source/destination IP metadata. DNS names are discarded, and no external-feed synchronization is implemented.
- Report jobs use a bounded queue and cap output at 1 MB/1,000 records. JSON and CSV are supported; PDF is a minimal text-only document without charts. Audit records are append-only through the application API, but the service has no authenticated actor attribution.
- The posture endpoint is informative and explicitly non-certifying. It maps selected implementation controls; it does not establish NIST/OWASP compliance or organizational readiness.
- The dashboard, traffic analytics, incident, IOC, report, and posture pages consume local API data. Further SOC visualizations, custom analytics views, and analyst workflow refinements remain incomplete.

## Validation record

- Backend: `python -m pytest -q` — **48 passed** (including SOC API and report tests). One Starlette deprecation warning notes its `httpx`-based `TestClient` is deprecated in favor of `httpx2`.
- Frontend: `npm --prefix frontend run lint` and `npm --prefix frontend run build` — **PASS**, including TypeScript compilation.
- Database: fresh Alembic upgrade and schema check, additive legacy upgrade/backup preservation, retention, and restore checks — **PASS** in the backend suite.
- Python dependencies: `python -m pip check` — **PASS**; `python -m pip_audit` — no known vulnerabilities. The editable local project is not published on PyPI and was skipped by the audit.
- Frontend dependencies: `npm --prefix frontend audit --omit=dev` — **0 vulnerabilities**; development dependencies are excluded by this command.
- Patch hygiene: `git diff --check` — **PASS**.

Live Windows/Npcap capture, PowerShell neighbor enumeration on Windows, and visibility on representative managed/Wi-Fi networks have not been tested here. A successful synthetic test does not establish operational network visibility.

## Remaining limitations

- No authentication or user roles; keep the API and frontend on loopback.
- Incident notes and audit entries use a local service actor, not a verified analyst identity.
- Threat feeds, authentication/RBAC, remote administration, and automatic domain/URL matching are not implemented.
- Report PDFs contain text only; the compliance posture is informative and is not certification.
- Vendor lookup, reverse DNS, router/DHCP integrations, and remote administration are not implemented.
- Neighbor tables and packet capture cannot observe all hosts or traffic on many switched/Wi-Fi networks.
- SQLite packet retention is disabled unless configured; long-running high-volume capture can grow the database. Queue drop counters must be checked before interpreting evidence.
- Risk scoring is deterministic triage support, not a verdict.
- Windows Npcap permissions, adapter naming, PowerShell output, and driver behavior require validation on an authorized Windows 11 host.
