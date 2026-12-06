# API documentation

The local API is served at `http://127.0.0.1:8000`; OpenAPI UI is available at `/docs`. It has no authentication and is intended for loopback only. Unless noted otherwise, list endpoints accept `limit` (1–1,000) and non-negative `offset`.

## Health, interfaces, capture

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Database status/size, persistence queue, discovery and notification metrics |
| GET | `/api/interfaces` | Host adapter names, IPv4/IPv6, MAC, link state, speed |
| GET | `/api/discovery/health` | Discovery queue, dropped observations, per-source errors |
| GET | `/api/capture` | Capture state, worker state, drops/errors, persistence queue state |
| POST | `/api/capture/start` | Start metadata capture on an exact host interface |
| POST | `/api/capture/stop` | Stop capture and drain capture worker |

Capture start JSON:

```json
{"interface": "Ethernet", "authorization_acknowledged": true}
```

Missing authorization returns 403; unknown interfaces return 404; adapter/start/stop failures return 503. Capture is passive and stores no payload.

## Device inventory

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/devices?q=&trust_state=&limit=100&offset=0` | Search/filter/paginate observed inventory |
| GET | `/api/devices/stats` | Total, recently seen, new in 24h, trusted and unclassified counts |
| GET | `/api/devices/{id}` | Device details |
| GET | `/api/devices/{id}/history` | IP/MAC/interface/source/status/trust history |
| POST | `/api/devices` | Record a caller-provided observation (legacy API retained) |
| PATCH | `/api/devices/{id}/trust?trusted=true` | Set trusted/untrusted state and history |
| PATCH | `/api/devices/{id}/notes` | Set analyst notes |

The discovery worker obtains observations from local interfaces, OS neighbor tables, and already-captured ARP metadata. POST `/api/devices` is retained for compatibility; it is not an active scan operation. Invalid IP/MAC input returns 422; missing IDs return 404.

## Packet metadata and events

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/packets?limit=100&offset=0` | Recent packet metadata (DNS names/payloads excluded) |
| GET | `/api/events` | Events with optional filters and pagination |
| PATCH | `/api/events/{id}/acknowledge` | Acknowledge without deleting |
| PATCH | `/api/events/{id}/false-positive` | Set classification and optional notes |
| PATCH | `/api/events/{id}/notes` | Update analyst notes |
| GET | `/api/detection-stats?hours=24` | Persisted event counts by rule and severity |

Event filters: `severity`, `source_ip`, `protocol`, `rule_id`, ISO-8601 `since`/`until`, `acknowledged`, and `false_positive`. Invalid addresses, severity values, time ranges, or pagination values return 422.

Detection event responses include `rule_id`, category/severity, source/destination/protocol, structured `evidence_fields`, human-readable evidence, deterministic `risk_score` and `risk_explanation`, analyst fields, and an ISO timestamp normalized to UTC.

## SOC summary and traffic analytics

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/soc/summary?minutes=1440` | Real persisted event/device/traffic KPIs, capture and persistence health, severity counts, and recent events |
| GET | `/api/analytics/traffic?minutes=60&bucket_minutes=5` | Packet/byte totals, timeline and rates, protocols, top addresses, and interface aggregates |
| GET | `/api/analytics/traffic?since=<ISO-8601>&until=<ISO-8601>&bucket_minutes=5` | Custom bounded time range (maximum seven days) |
| GET | `/api/analytics/protocols?minutes=60` | Protocol distribution |
| GET | `/api/analytics/sources?minutes=60` | Top source addresses |
| GET | `/api/analytics/destinations?minutes=60` | Top destination addresses |
| GET | `/api/analytics/interfaces?minutes=60` | Interface-specific traffic |
| GET | `/api/analytics/profiles?hours=24&limit=100&offset=0` | Address-based passive traffic profiles and related detections |
| GET | `/api/analytics/devices/{id}?hours=24` | Current versus prior equal-duration traffic comparison |
| GET | `/api/analytics/devices/{id}/traffic?hours=24` | Alias for the device behavior comparison |

Supported timeline buckets are 1, 5, 15, 60, and 1,440 minutes; a request is rejected if it would create more than 2,016 buckets. Rates are per-bucket averages. Profiles are keyed by observed source IP, not user identity; current behavior comparisons expose heuristic volume and new-destination indicators, not proof of compromise.

## Incidents

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/incidents` | Create an analyst-managed incident; optionally associate existing detection and device IDs |
| GET | `/api/incidents?status=&severity=&assigned_analyst=&source_ip=&since=&until=&limit=100&offset=0` | Filter and page incidents |
| GET | `/api/incidents/{id}` | Incident details and related detection evidence |
| PATCH | `/api/incidents/{id}` | Update title, description, severity, priority, or analyst assignment |
| POST | `/api/incidents/{id}/status` | Apply a permitted lifecycle transition |
| POST | `/api/incidents/{id}/events` | Associate an existing detection |
| POST | `/api/incidents/{id}/devices` | Associate an observed device |
| POST | `/api/incidents/{id}/notes` | Add a timestamped analyst note |
| POST | `/api/incidents/{id}/evidence` | Reference an existing event, device history, packet metadata, or IOC match |
| GET | `/api/incidents/{id}/timeline?limit=200&offset=0` | Read append-only incident activity |

Statuses are `NEW`, `OPEN`, `INVESTIGATING`, `CONTAINMENT_RECOMMENDED`, `RESOLVED`, `CLOSED`, and `FALSE_POSITIVE`; invalid transitions are rejected. The local service has no authenticated analyst identity, so records currently use a local service actor and must not be interpreted as attributable user actions.

## Local threat intelligence

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/threat-indicators` | Add a validated local IPv4/IPv6, domain, URL, or analyst-supplied hash indicator |
| GET | `/api/threat-indicators?q=&indicator_type=&enabled=&limit=100&offset=0` | Search and page local indicators |
| GET | `/api/threat-indicators/{id}` | Indicator details and preserved match count |
| PATCH | `/api/threat-indicators/{id}` | Update supported indicator metadata or enabled state |
| DELETE | `/api/threat-indicators/{id}` | Disable an indicator without removing historical matches |
| POST | `/api/threat-indicators/import` | Import a bounded JSON indicator list |
| GET | `/api/threat-indicators/export?format=json` | Export up to 5,000 indicators as JSON or CSV |
| GET | `/api/threat-matches?indicator_id=&minutes=10080&limit=100&offset=0` | List actual metadata matches |

Only source/destination IP indicators can currently match captured packet metadata. DNS names are not retained, so domain and URL matching is unavailable. External feed synchronization is not implemented; indicators are not automatically trusted or blocked.

## Reports, audit, and posture

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/reports` | Queue a bounded background report (`network_summary`, `device_inventory`, `new_devices`, `detection_summary`, `critical_high`, `incident_investigation`, `threat_matches`, `traffic_analytics`, `analyst_activity`, or `system_health`) |
| GET | `/api/reports?limit=100&offset=0` | Report job history |
| GET | `/api/reports/{id}` | Report status and metadata |
| GET | `/api/reports/{id}/download` | Download a completed JSON, CSV, or text-based PDF report |
| GET | `/api/audit?action=&resource_type=&limit=100&offset=0` | Read append-only application audit entries |
| GET | `/api/security-posture` | Informative control mappings and implementation status; not a compliance certification |

Report date ranges are limited to 365 days. The report queue is bounded; a full queue returns 503. Report output is capped at 1 MB/1,000 records. Audit actors are service-local labels because authentication and user management are not implemented.

## Detection configuration and exclusions

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/detection-rules` | List available rules and persisted configuration |
| GET | `/api/detection-rules/{rule_id}` | Get one rule |
| PATCH | `/api/detection-rules/{rule_id}` | Update enabled state, threshold, window, severity, cooldown |
| GET | `/api/detection-exclusions?include_expired=false` | List active exclusions |
| POST | `/api/detection-exclusions` | Create temporary source/rule exclusion |
| DELETE | `/api/detection-exclusions/{id}` | Remove an exclusion; action is audited |

Exclusion JSON:

```json
{
  "source_ip": "192.0.2.10",
  "rule_id": "udp_rate",
  "duration_minutes": 60,
  "reason": "Authorized test endpoint"
}
```

Omit `rule_id` to exclude that source from all rules. Durations are limited to 1 minute–30 days. Invalid rule IDs/configuration return 422; missing resources return 404.

## WebSocket

`/api/ws/alerts` sends `{"type":"connected"}`, then persisted event notifications (`event`) or updates (`event_updated`). The hub allows at most 32 subscribers and bounded buffers. Slow clients can lose transient notifications; reconnect with backoff and refresh `GET /api/events`. The database is the durable event source.

Browser WebSocket origins are checked against loopback development origins by default. Override with a comma-separated `SNIFFER_TRUSTED_ORIGINS` list when using a different local frontend origin. Clients without an `Origin` header are allowed for non-browser use; this is not authentication.
