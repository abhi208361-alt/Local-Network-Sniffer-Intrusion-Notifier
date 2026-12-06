# Detection engine

All findings describe observed metadata and are not proof of malicious intent. Rule counters use per-source sliding windows, bounded state, and per-rule cooldowns. DNS query contents are never stored; DNS indicators use only query-shape measurements.

| Category | Default threshold | Meaning |
|---|---:|---|
| `potential_flooding` | 30 TCP SYNs / 10 seconds | Elevated SYN packet rate from one source |
| `port_scan_indicator` | 20 distinct TCP destination ports / 10 seconds | Connections to many distinct destination ports |
| `udp_traffic_anomaly` | 100 UDP packets / 10 seconds | Elevated UDP volume from one source |
| `icmp_traffic_anomaly` | 50 ICMP packets / 10 seconds | Elevated ICMP volume from one source |
| `abnormal_packet_rate` | 500 parsed packets / 10 seconds | Elevated aggregate packet rate from one source |
| `repeated_connection_attempts` | 30 TCP SYNs to one destination/port / 10 seconds | Repeated connection attempts |
| `suspicious_dns_pattern` | Query name at least 100 bytes or one label at least 50 bytes | Unusually long DNS query shape; not a verdict |

Thresholds are configurable at process start with integer environment values `SNIFFER_SYN_THRESHOLD`, `SNIFFER_SCAN_THRESHOLD`, `SNIFFER_UDP_THRESHOLD`, `SNIFFER_ICMP_THRESHOLD`, `SNIFFER_CONNECTION_THRESHOLD`, `SNIFFER_PACKET_RATE_THRESHOLD`, and `SNIFFER_DNS_QUERY_LENGTH_THRESHOLD`. Use `SNIFFER_DETECTION_WINDOW_SECONDS` and `SNIFFER_DETECTION_COOLDOWN_SECONDS` for window and cooldown durations. Invalid values stop initialization rather than silently reverting.

Default cooldown is 30 seconds. State is bounded to 4,096 source/key windows and at most 2,048 recent observations per window. High-volume activity may exceed these caps and counts are indicators, not packet-perfect forensic totals. Adjust thresholds for the authorized network's baseline to reduce false positives.
