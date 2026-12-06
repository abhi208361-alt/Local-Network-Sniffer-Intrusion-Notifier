# Architecture

```mermaid
flowchart LR
  NIC[Authorized host interface] --> SC[Scapy capture adapter]
  SC --> Q[Bounded metadata queue]
  Q --> P[Header and DNS-shape parser]
  P --> D[Bounded sliding-window detector]
  P --> DB[(SQLite / SQLAlchemy)]
  D --> DB
  D --> WS[WebSocket alert hub]
  API[FastAPI localhost API] --> DB
  API --> WS
  WS --> UI[React / TypeScript dashboard]
  API --> UI
```

Capture is opt-in and limited to one host interface at a time. Packet payloads and DNS names are not persisted; DNS analysis retains only query-shape counts. Detection findings and device observations are persisted as evidence-bearing events. The WebSocket channel is a low-latency notification path, while the database-backed events endpoint remains the durable history and recovery source.

The current deployment is a single-process local application. It has no user identity boundary, distributed queue, or multi-worker coordination. Keep FastAPI and Vite bound to loopback; remote deployment requires authentication, authorization, origin controls, TLS, secret handling, and operational review.
