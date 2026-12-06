# Local Network Sniffer & Intrusion Notifier

A local-first, passive defensive monitor for packet metadata visible to a network interface you are authorized to monitor. It maintains a SQLite inventory from local interfaces, the operating-system neighbor table, and ARP observations already visible to capture. Configurable detection rules persist evidence-backed indicators; an alert is not proof of compromise.

## Features

- FastAPI backend and React/TypeScript interface for inventory, capture, events, rules, and health.
- Opt-in Scapy capture with an explicit authorization acknowledgement. Packet payloads and DNS names are discarded.
- Bounded capture, persistence, discovery, and notification queues; packet metadata and its detections are committed in batches.
- Additive Alembic startup migration with a pre-migration SQLite backup, database health/size and queue metrics, optional retention, and backup/restore commands.
- Passive local-interface and IPv4/IPv6 neighbor-table discovery; passive ARP learning from captured frames. No probes or active scans are sent.
- Historical device identity/source/trust changes, confidence and observation state; new-device events.
- Nine configurable rate/volume indicators with per-source/per-rule cooldowns, analyst acknowledgement, false-positive classification, scoped temporary exclusions, evidence, and deterministic risk explanations.
- Reconnectable WebSocket notifications backed by persistent events.
- SOC dashboard metrics, bounded traffic analytics, address-based behavior profiles, and explainable baseline comparisons.
- Analyst-managed incident timelines, local IOC management/matching, asynchronous JSON/CSV/PDF reports, and append-only application audit history.
- A security posture view that documents implemented and missing controls without claiming certification.

Unknown devices remain **unclassified** unless an analyst assigns a trust state. Capture and neighbor-table visibility depend on the host, interface, drivers, and network topology; this application cannot guarantee complete network visibility.

## Requirements and startup

Python 3.12+ and Node.js 22+ are required. On Windows, install a compatible Npcap version before capture. From PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[test]"
$env:SNIFFER_DATA_DIR = "data"
python -m sniffer
```

The backend binds to `127.0.0.1:8000`. On first startup, Alembic creates or additively upgrades the database at `data/monitor.db`; an existing unstamped SQLite database is backed up beside the database before migration. `/docs` provides the interactive API reference.

In another terminal:

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Vite binds to loopback and proxies `/api` requests and WebSockets to the backend. The application does not automatically load `.env` files; `.env.example` lists supported settings.

## Operations and checks

Retention is disabled by default (`SNIFFER_RETENTION_DAYS=0`). When set to a positive number, startup removes expired packet, event, and device-history rows. Back up before operational use:

```powershell
python -m sniffer.db_ops backup --output backups\monitor.db
python -m sniffer.db_ops restore --input backups\monitor.db
```

Stop the application before restore. Restore makes a safety copy of an existing database first. See [DATABASE_OPERATIONS.md](DATABASE_OPERATIONS.md) for custom database URLs and recovery.

```powershell
python -m pytest -q
npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend run build
python -m pip check
python -m pip_audit
npm --prefix frontend audit --omit=dev
```

## Security and limitations

Capture requires an explicit authorization acknowledgement and only stores metadata. The application performs no network probes, packet injection, firewall modifications, blocking, credential collection, or payload retention. Keep the unauthenticated API on loopback; remote deployment is not supported. The Windows/Npcap adapter path has not been live-tested in this development environment.

Host neighbor tables are incomplete snapshots, particularly for switched and Wi-Fi client networks. Devices may lack a MAC address or hostname, and MAC randomization can make identity uncertain. Vendor enrichment, router/DHCP integrations, authentication/RBAC, external threat-feed synchronization, and complete packet visibility are not implemented. Domain and URL IOCs are retained for analyst reference but cannot match DNS because DNS names are deliberately discarded. See [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) and [ETHICAL_GUIDELINES.md](ETHICAL_GUIDELINES.md).

## Documentation

- [Architecture](ARCHITECTURE.md)
- [Windows 11 setup](WINDOWS_SETUP.md)
- [API documentation](API_DOCUMENTATION.md)
- [Database operations](DATABASE_OPERATIONS.md)
- [Detection engine and tuning](DETECTION_ENGINE.md)
- [Testing and CI](TESTING.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [Development status and audit](DEVELOPMENT_STATUS.md)
