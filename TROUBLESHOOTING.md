# Troubleshooting

- **API is unavailable:** start `python -m sniffer`; the backend listens on `127.0.0.1:8000`.
- **Frontend cannot reach API:** start Vite with `npm run dev`; its `/api` proxy targets the loopback backend.
- **No adapters listed:** check host network adapter state and permissions. Interface names come from the operating system.
- **Capture cannot start on Windows:** verify Npcap installation, WinPcap compatibility mode, exact adapter selection, driver health, and required capture permissions. The app does not elevate privileges.
- **No packets from other Wi-Fi clients:** ordinary client mode commonly exposes only traffic visible to that host; this is an adapter limitation, not an application filter.
- **WebSocket shows reconnecting:** confirm the API is running, the Vite `/api` proxy supports WebSockets, and refresh the events page. Persisted events remain available through `GET /api/events`.
- **Queue drops or capture errors increase:** stop capture, confirm the selected adapter and permissions, and lower traffic volume or tune collection before resuming. Do not treat dropped metadata as complete evidence.
- **Database migration fails:** back up the local database before manual recovery. The current additive migration only adds nullable DNS metadata columns; it does not delete existing rows.
- **Tests fail due to missing tools:** install the project extras with `python -m pip install -e ".[test]"` and frontend lockfile dependencies with `npm --prefix frontend ci`.
