# Architecture

```mermaid
flowchart LR
  NIC[Authorized host interface] --> SC[Scapy metadata parser]
  SC --> CQ[Bounded capture queue]
  CQ --> PW[Capture metadata consumer]
  PW --> PQ[Bounded persistence queue]
  PQ --> DET[Thread-safe bounded rule windows]
  DET --> TX[One batched database transaction]
  TX --> DB[(SQLite / Alembic)]
  TX --> HUB[Bounded alert notification hub]
  HUB --> WS[WebSocket clients]
  IF[Host interface addresses] --> DQ[Bounded discovery queue]
  NT[Windows IPv4/IPv6 or Linux neighbor table] --> DQ
  PW -->|Observed ARP metadata| DQ
  DQ --> DB
  API[FastAPI on 127.0.0.1] --> DB
  API --> HUB
  WS --> UI[React / TypeScript dashboard]
  API --> UI
```

Capture callbacks parse only metadata and place it in a bounded queue. The capture consumer submits metadata without waiting for database work. The persistence worker evaluates rules and commits packet rows and related detections together, in batches of up to 64 records. Queue drops, failed writes, and queue depth are visible through health and capture APIs. Database transactions complete before detection notifications are published.

Device discovery runs independently. It reads local addresses and operating-system neighbor tables and accepts already-observed ARP metadata; it never probes the network. A bounded worker upserts inventory and appends identity/trust history. Windows uses read-only `Get-NetNeighbor` calls for IPv4 and IPv6; Linux uses read-only `ip neigh` commands. Unsupported platforms and command errors are reported in discovery health.

The SQLite schema is managed by Alembic. Startup backs up an existing unstamped SQLite database before running the additive baseline. SQLite WAL and a busy timeout support the local reader/writer workload. Packet/event/device-history retention is disabled unless `SNIFFER_RETENTION_DAYS` is positive.

The notification hub limits clients and buffers; slow consumers may lose in-memory notifications. Persisted `/api/events` is the authoritative history, and clients refresh it after reconnecting. The WebSocket is not a second event store.

This is a single-process local application. FastAPI binds to loopback by default and has no authentication. Do not expose it on a network. Discovery and capture visibility depend on the host adapter, drivers, permissions, and topology; the application does not promise complete visibility.
