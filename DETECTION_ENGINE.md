# Detection engine

Detections are metadata-based threshold indicators, not proof of malicious intent or compromise. No packet payloads or DNS query names are inspected or retained. Each rule has an ID, enabled state, threshold, observation window, severity, and cooldown, editable through the API and **Detection rules** page. Configuration persists in SQLite.

| Rule ID | Default threshold and window | Meaning |
|---|---|---|
| `syn_rate` | 30 TCP SYN packets / 10 seconds | Elevated SYN packet rate from one source |
| `tcp_port_scan` | 20 distinct TCP destination ports / 10 seconds | Connections observed to many distinct ports from one source |
| `repeated_connections` | 30 TCP SYN packets to one destination/port / 10 seconds | Repeated connection attempts |
| `udp_rate` | 100 UDP packets / 10 seconds | Elevated UDP packet rate from one source |
| `icmp_rate` | 50 ICMP packets / 10 seconds | Elevated ICMP packet rate from one source |
| `dns_metadata` | Query length at least 100 bytes, or longest label at least 50 bytes | Unusual DNS query shape; only length/count metadata is used |
| `source_traffic_spike` | 500 parsed packets / 10 seconds | High packet count from one source |
| `destination_concentration` | 1,000 packets / 10 seconds | High observed packet count to one destination |
| `protocol_volume` | 1,000 packets / 10 seconds | High volume for one protocol from one source |

Per-rule thresholds can be configured from 1 to 10,000,000; windows are 0.1–86,400 seconds; cooldowns are 0–604,800 seconds. Severity is `informational`, `low`, `medium`, `high`, or `critical`. Rule defaults can be set at process start with integer environment values `SNIFFER_SYN_THRESHOLD`, `SNIFFER_SCAN_THRESHOLD`, `SNIFFER_UDP_THRESHOLD`, `SNIFFER_ICMP_THRESHOLD`, `SNIFFER_CONNECTION_THRESHOLD`, `SNIFFER_PACKET_RATE_THRESHOLD`, and `SNIFFER_DNS_QUERY_LENGTH_THRESHOLD`. Shared initial durations are set by `SNIFFER_DETECTION_WINDOW_SECONDS` and `SNIFFER_DETECTION_COOLDOWN_SECONDS`. Invalid values stop initialization rather than silently reverting.

Cooldown keys are `(rule_id, source_ip)`, so suppressing or cooling down one indicator does not silence unrelated rules. State is protected by a lock and bounded to 4,096 rule/source windows, at most 2,048 observations in each window, and bounded cooldown/history maps. Windows expire on observation and bounded periodic cleanup. High-volume activity may exceed these caps; use queue-drop metrics when evaluating completeness.

## Evidence and risk

Persisted detections include source, destination when present, protocol, timestamps, structured evidence fields, and a human-readable explanation. DNS evidence contains only query length, label count, maximum label length, and recent shape count. Analysts can acknowledge, classify false positives, add notes, and create temporary exclusions without deleting the original event.

Risk score is a deterministic triage heuristic, capped at 100:

- Base points by severity: informational 5, low 25, medium 45, high 65, critical 85.
- Evidence ratio contribution: `round((observed / threshold) * 5)`, capped at 15.
- Repeated alert contribution: 3 points for each recent repeat, capped at 12.

The event stores the score and contributing-factor explanation. This is not a probability, machine-learning confidence, or claim of compromise.

## False-positive and suppression workflow

Event acknowledgement preserves evidence. A false-positive classification is separately stored with analyst notes. A temporary exclusion is scoped to a source IP and optionally a single rule ID; source-only exclusions apply to all rules for that source. Exclusions expire after the configured duration (1 minute to 30 days), and create/remove or global rule enable/disable actions are audited. Rule exclusion does not disable unrelated rules.

Tune thresholds against a known authorized baseline. Increasing thresholds may reduce noise but can miss lower-rate behavior. No rule takes a blocking, firewall, or network-interference action.

## API

- `GET /api/detection-rules`, `GET /api/detection-rules/{rule_id}`, `PATCH /api/detection-rules/{rule_id}`
- `GET /api/events` filters by severity, source, protocol, rule, time range, acknowledgement, and false-positive state; pagination uses `limit` and `offset`.
- `PATCH /api/events/{id}/acknowledge`, `/false-positive`, and `/notes`
- `GET`, `POST`, and `DELETE /api/detection-exclusions`
- `GET /api/detection-stats?hours=24`
- `GET /api/ws/alerts` sends persisted event notifications and updates.

See [API_DOCUMENTATION.md](API_DOCUMENTATION.md) for request shapes and status codes. WebSocket consumers should reconnect with backoff and refresh the database-backed event list; slow subscribers can lose transient notifications.
