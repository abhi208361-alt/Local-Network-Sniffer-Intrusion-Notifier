# Local Network Sniffer & Intrusion Notifier

A local-first, detection-only network monitor for packet metadata visible to a network interface you are authorized to monitor. It maintains a SQLite inventory, records packet headers, and raises bounded sliding-window indicators for elevated TCP SYN rates and connections to many TCP ports. Findings describe observable patterns only; they do not establish malicious intent.

## What is included

- FastAPI backend and API-backed React/TypeScript SOC dashboard with overview, interfaces, devices, packet monitor, events, reports, and health pages.
- FastAPI endpoints for health, local interfaces, discovered-device inventory, packet metadata, security events, and capture control.
- SQLite persistence for devices, packet metadata, security events, configurable-rule storage, and application settings.
- Scapy capture adapter with a bounded metadata queue; packet payloads and DNS names are not stored.
- Explicit authorization acknowledgement required for capture start.
- Bounded sliding-window indicators for SYN rate, TCP port scans, repeated connections, UDP/ICMP volume, abnormal per-source packet rates, and long DNS query shapes.
- Persistent security events with a reconnectable WebSocket notification stream.
- JSON/CSV downloads of persisted inventory and events, plus recent packet metadata in JSON.
- Backend tests using synthetic packets and temporary databases; frontend lint/build and GitHub Actions CI.

This is not a complete multi-user SOC platform. It does **not** include account authentication/roles, event correlation, incident management, active device discovery, PDF reports, Windows Firewall inspection, or a full detection-rule/settings UI. Device records are currently added through the API and capture does not infer device identity or maliciousness. See [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for the audit and outstanding limitations.

## Requirements and startup

Python 3.12 or newer is required. Install and start the API from the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
$env:SNIFFER_DATA_DIR = "data"
python -m sniffer
```

The server binds to `127.0.0.1:8000` by default. Browse to `http://127.0.0.1:8000/docs` for the interactive API reference. The database is created at `data/monitor.db`; set `SNIFFER_DATA_DIR` to change the storage directory or `SNIFFER_DATABASE_URL` to use a SQLAlchemy URL. `.env.example` documents the default data-directory setting; copy its value into your shell environment because the app does not automatically load `.env` files.

In another terminal, install and start the frontend:

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. The Vite development server proxies `/api` requests to the loopback backend.

Run backend tests and frontend checks/build:

```powershell
python -m pytest
npm --prefix frontend run lint
npm --prefix frontend run build
```

## Capture prerequisites and limitations

On Windows, install a compatible Npcap version with WinPcap API compatibility enabled. Capturing may require an elevated terminal depending on the adapter and Npcap configuration; the application does not elevate itself. Select an interface returned by `GET /api/interfaces`, then call `POST /api/capture/start` with its exact name and `"authorization_acknowledged": true`. Stop with `POST /api/capture/stop`.

The endpoint records only packet metadata visible to the selected adapter. Ordinary Wi-Fi client mode generally cannot see unicast traffic exchanged between other clients; use an authorized monitor-mode adapter or network tap where appropriate. Interface discovery and capture availability depend on the operating system, driver, permissions, and installed Npcap/libpcap. The development environment may not provide these prerequisites.

Capture is passive and detection-only. No scanning, blocking, firewall changes, elevation, or attack traffic is performed. Keep the API bound to loopback; authentication and remote deployment hardening are not included yet.

Detection thresholds can be configured through the `SNIFFER_*` environment variables documented in [DETECTION_ENGINE.md](DETECTION_ENGINE.md). Security events persist in SQLite and the events page subscribes to `/api/ws/alerts`; reconnects reload persisted event history.

## API summary

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | API and database health |
| GET | `/api/interfaces` | Local adapter addresses and status |
| GET, POST | `/api/devices` | View or record an observed device |
| PATCH | `/api/devices/{id}/trust?trusted=true` | Mark an inventory item trusted/untrusted |
| GET | `/api/packets?limit=100` | Recent stored packet metadata |
| GET | `/api/events?limit=100` | Recent events |
| PATCH | `/api/events/{id}/acknowledge` | Acknowledge an event |
| WebSocket | `/api/ws/alerts` | Receive persisted new-event and event-update notifications |
| GET | `/api/capture` | Capture status |
| POST | `/api/capture/start` | Start authorized metadata capture |
| POST | `/api/capture/stop` | Stop capture |

## Ethical use

Use only on networks and interfaces you own or have explicit permission to monitor. Notify affected users as required by policy and law, minimize retention, and do not use observed metadata to infer more than the evidence supports. See [ETHICAL_GUIDELINES.md](ETHICAL_GUIDELINES.md).

## Project documentation

- [Architecture](ARCHITECTURE.md)
- [Windows 11 setup](WINDOWS_SETUP.md)
- [API reference](API_DOCUMENTATION.md)
- [Detection rules and tuning](DETECTION_ENGINE.md)
- [Testing and CI](TESTING.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [Development audit and status](DEVELOPMENT_STATUS.md)
