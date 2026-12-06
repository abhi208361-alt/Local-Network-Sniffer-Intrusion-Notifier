# Development status and repository audit

## Audit scope

Reviewed the backend modules (`sniffer/`), SQLAlchemy models and database setup, the full existing test file, all React pages and shared frontend modules, package/configuration files, README, and ethical-use guidance. The repository is a small working prototype rather than the complete multi-user SOC platform in the project brief.

## Existing implementation

- FastAPI runs on loopback by default; the Vite development server also binds to loopback.
- Scapy captures on one explicitly selected host interface after an explicit authorization acknowledgment. Payload bytes are discarded.
- Packet metadata, device inventory, security events, basic detection-rule records, and settings are stored in SQLite/SQLAlchemy.
- Inventory is updated through an API endpoint; capture does not passively discover host identities.
- Sliding windows already detect elevated TCP SYN rates and TCP connections to many distinct ports. Findings are indicators, not confirmation.
- React pages provide API-backed overview, interfaces, device trust management, packet monitoring, event acknowledgment, JSON/CSV exports, and basic health.
- Existing tests cover packet parsing, SYN/scan rules, interfaces, device/event endpoints, and the capture authorization gate.

## Changes in this upgrade

- Added bounded sliding-window indicators for UDP and ICMP volume, per-source packet rate, repeated TCP SYN connections, and unusually long DNS query shape.
- DNS query text is not retained: only query length, label count, and maximum label length are persisted. Optional DNS columns are added to existing packet tables without dropping rows.
- Added environment-configurable detection thresholds and cooldown/window values.
- Exposed capture processing errors and the latest error in capture status instead of silently discarding callback/parser failures.
- Added a bounded, reconnectable WebSocket alert stream; event records remain in the database and acknowledgments are broadcast as updates.
- Added focused unit/API/WebSocket/schema-compatibility tests and CI for backend tests and frontend lint/build.

## Gaps, risks, and limitations

| Area | Current status |
|---|---|
| Authentication, registration, roles, authorization, session invalidation | Not implemented. Keep the service on loopback; do not expose it remotely. |
| Device discovery, history, classification, randomized MAC handling | Inventory can be manually synchronized through the API only; no ARP scan or Windows neighbor-table polling. Unknown is not treated as malicious. |
| Event correlation and incident investigation | Not implemented; detections remain independent evidence-backed indicators. |
| Threat intelligence and AI explanations | Not implemented. No external provider is contacted. |
| PDF or date-range reporting | JSON/CSV exports exist in the browser and are limited to current API result caps. |
| Detailed dashboard statistics and packet filters | Current charts derive from recent packet results; packet monitor has no server-side filtering or pagination. |
| Retention and performance | Packet rows are committed synchronously one at a time and are not automatically expired. Sustained high-volume capture can grow SQLite and affect throughput. The Scapy metadata queue and analyzer windows are bounded. |
| Schema management | Startup adds the new nullable DNS columns to an existing `packet_metadata` table. There is no general migration framework for future schema changes. |
| API security | No authentication, CSRF mechanism, rate limits, or configurable CORS policy. Loopback binding is a security boundary, not a substitute for remote deployment hardening. |
| Windows 11 | Npcap, driver, adapter, and permission requirements are documented; actual capture cannot be confirmed on non-Windows/non-Npcap hosts. Firewall inspection is not implemented and no firewall settings are changed. |

## Validation record

- `.venv/bin/python -m pytest -q` — 16 passed.
- `npm --prefix frontend run lint` — passed.
- `npm --prefix frontend run build` — TypeScript check and Vite production build passed.
- `git diff --check` — passed.

Live packet capture and Windows/Npcap behavior require an authorized Windows lab and cannot be established by synthetic unit tests. CI has been added but was not run on GitHub in this session.

## Recommended next work

Implement a general migration system and retention/batched persistence before high-volume use, then add authenticated RBAC and audit logs before any network exposure. Follow with event correlation/incidents, server-side pagination/filters, ARP/neighbor-table discovery, and Windows-specific integration coverage. Optional external integrations should remain disabled by default and must exclude private/internal addresses.
