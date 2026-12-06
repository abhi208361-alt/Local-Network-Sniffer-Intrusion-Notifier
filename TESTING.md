# Testing

Install the declared test dependencies and run from the repository root:

```sh
python -m pip install -e ".[test]"
python -m pytest -q
npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend run build
```

Backend tests use synthetic Scapy packets and temporary SQLite databases. They cover metadata-only packet parsing, DNS query-shape redaction, TCP/UDP/ICMP indicators, bounded windows, capture authorization, device/event APIs, WebSocket notifications, and an additive migration for existing packet tables.

GitHub Actions runs backend tests on Python 3.12 and frontend lint/build on Node.js 22. Live capture is intentionally not exercised in CI; validate Npcap and supported adapters only in an authorized Windows lab.
