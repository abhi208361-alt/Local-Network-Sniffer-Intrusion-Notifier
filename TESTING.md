# Testing

From the repository root, install project/test dependencies and run:

```powershell
python -m pip install -e ".[test]"
python -m pytest -q
npm --prefix frontend ci
npm --prefix frontend run lint
npm --prefix frontend run build
python -m pip check
python -m pip install pip-audit
python -m pip_audit
npm --prefix frontend audit --omit=dev
```

`pip-audit` is a validation tool and is not a runtime dependency. It cannot resolve the local editable project from PyPI, so it reports that package as unscanned while auditing installed third-party distributions. `npm audit --omit=dev` checks production packages only; development dependencies are outside that command's scope.

The backend suite uses synthetic Scapy packets and temporary SQLite databases. It covers metadata-only parsing, DNS redaction, rule thresholds/windows/cooldowns and risk explanations, additive migration/data preservation/schema drift, backups/restores, batched persistence and overflow/failure metrics, device neighbor parsing and identity history, API validation/workflows, and WebSocket events.

Alembic upgrade and schema consistency checks are exercised in the backend suite. To check a working database manually, first back it up, then run `alembic upgrade head` and `alembic check`.

GitHub Actions runs the backend suite and Python dependency audit on Python 3.12 and frontend lint/build/production audit on Node.js 22. Live capture is intentionally not exercised in CI. Validate Npcap, Windows neighbor commands, and actual network visibility only on an authorized Windows lab.
