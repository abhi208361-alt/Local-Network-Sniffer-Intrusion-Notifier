# Troubleshooting

- **API unavailable:** start `python -m sniffer`; it listens on `127.0.0.1:8000`.
- **Frontend cannot reach API:** start Vite with `npm run dev`; check its loopback `/api` proxy and WebSocket support.
- **Capture denied or no packets on Windows:** verify Npcap installation, WinPcap API compatibility, exact adapter name, driver health, existing permissions, and that the adapter can see the traffic. The app does not elevate privileges.
- **No packets from other Wi-Fi clients:** ordinary client mode commonly exposes only traffic visible to that host; this is a network/adapter visibility limitation, not a detector failure.
- **Discovery reports unsupported platform or command errors:** check `/api/discovery/health`. Windows requires PowerShell `Get-NetNeighbor`; Linux discovery uses `ip neigh` and `ip -6 neigh`. Discovery is read-only and does not probe when a command is unavailable.
- **Device missing an address/MAC/hostname:** neighbor caches can be incomplete, and capture only sees metadata delivered to the selected interface. Empty vendor/hostname fields are intentional when a reliable local value is unavailable.
- **High queue drops:** inspect `/api/health` and `/api/capture`. Drops mean recorded evidence is incomplete. Stop capture, verify storage health, and tune the observation rate/retention policy before resuming.
- **Failed database writes:** stop capture, read the reported `last_error`, preserve the database and backup copies, verify disk space and SQLite integrity, and restore only from a verified backup.
- **Migration fails:** do not delete the database. Startup creates a `.pre-migration-*.bak` before upgrading an unstamped SQLite file. Preserve both files and inspect the startup traceback before recovery.
- **WebSocket reconnects:** refresh persisted `/api/events` after the API returns. Notifications are bounded and transient; the database event list is authoritative.
- **Exclusion has no effect:** check its source IP, optional rule ID, and expiration in the Detection rules page. A null rule ID applies to all rules for that source.
- **Risk score seems high/low:** inspect the stored severity, evidence ratio, and repeat-observation explanation. Scores are deterministic triage heuristics, not probabilities.
