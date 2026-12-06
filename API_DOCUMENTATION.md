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
