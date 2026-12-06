# API documentation

The local API is served at `http://127.0.0.1:8000`; OpenAPI UI is available at `/docs`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | API/database connectivity |
| GET | `/api/interfaces` | Host adapter name, addresses, link state, and speed |
| GET, POST | `/api/devices` | List inventory or record an observed IP/MAC/hostname |
| PATCH | `/api/devices/{device_id}/trust?trusted=true` | Set a device trust label |
| GET | `/api/packets?limit=100` | Read recent packet metadata; limit 1–1000 |
| GET | `/api/events?limit=100` | Read persisted events; limit 1–1000 |
| PATCH | `/api/events/{event_id}/acknowledge` | Acknowledge an event |
| GET | `/api/capture` | Capture state, queue drops, and processing error summary |
| POST | `/api/capture/start` | Start capture on an exact interface name |
| POST | `/api/capture/stop` | Stop capture |
| WebSocket | `/api/ws/alerts` | Receive persisted event notifications and event updates |

Capture start accepts JSON with `interface` and `authorization_acknowledged: true`; missing authorization returns HTTP 403. Unknown interfaces return 404. Capture startup failures return a generic 503 message.

The WebSocket sends `{"type":"connected"}` after connecting, then `{"type":"event","event":{...}}` for new event records and `{"type":"event_updated","event":{...}}` for acknowledged records. Its in-memory queue is bounded; clients should reconnect with backoff and refresh `/api/events` after reconnecting. The WebSocket does not replace persistent event history.

This API has no authentication or authorization. It is intended for localhost-only development and must not be exposed remotely.
