# Architecture and data flow

## Components

### Core library

`core/src/lib.rs` exposes the Rust modules used by the CLI, watcher and server.

Major modules include:

- `agent`: Linux process monitoring.
- `network`: Linux network socket collection.
- `fim`: Linux file integrity monitoring.
- `windows_agent`: Windows process and network collection.
- `windows_fim`: Windows file integrity monitoring.
- `ingestion` and `pipeline`: event validation and processing.
- `storage`: JSONL event persistence.
- `database` and `api_database`: SQLite storage and API-side event access.
- `detection`: rule loading and alert evaluation.
- `intel`: IOC loading and matching.
- `brain`: contextual incident analysis.
- `forensics`: timeline creation and replay.
- `process_graph`: process relationship data.
- `reverse`: file analysis.
- `auth`: account, password and session management.
- `email`: account verification and password-reset email support.
- `simulator`: synthetic event generation.

### CLI

`core/src/main.rs` provides one-shot commands for ingestion, querying, detection, intelligence matching, file analysis, incident analysis, database operations, simulation and forensics.

### Watcher

`core/src/bin/evavx-watch.rs` is the continuous endpoint pipeline.

On Linux it starts process, network and FIM collection threads, evaluates new events, updates the process graph and forensic timeline, and writes alerts.

On Windows it starts Windows process/network and FIM collection, evaluates events, updates the graph and timeline, and writes a BRAIN report using the configured IOC database.

### Server

`core/src/bin/evavx-server.rs` provides the Axum HTTP server and serves the browser console.

It imports JSONL events into its SQLite API database during startup.

The server currently binds to:

```text
127.0.0.1:8080
```

### Console

`console/` contains the browser application:

- `index.html`
- `app.js`
- `style.css`

The server serves these assets and the API from the same origin.

## Data flow

```text
Linux process monitor ─┐
Linux network monitor ─┼──> JSONL event storage
Linux FIM monitor ─────┘          |
                                  v
                           Detection engine
                                  |
                                  v
                              Alerts JSONL
                                  |
                 ┌───────────────┴───────────────┐
                 v                               v
            Process graph                  Forensic timeline
                 |                               |
                 └───────────────┬───────────────┘
                                 v
                          HTTP API / SQLite
                                 |
                                 v
                           Web console

Linux BRAIN analysis:
Manual CLI command using events, alerts and IOC database.

Windows monitoring:
Windows collectors -> detection -> alerts, process graph,
forensic timeline and automatic BRAIN report.
```

Windows uses its platform-specific collectors and configuration, writing to the corresponding Windows runtime paths.

## Event storage

Event records are stored as JSON Lines (JSONL): one JSON object per line. This format supports append-oriented collection and later ingestion.

Alerts are also written as JSONL.

Timeline, process graph and BRAIN report outputs are JSON documents.

## Persistence

The platform uses:
- JSONL for collected events and alerts.
- JSON files for timeline, process graph, FIM baselines and BRAIN reports.
- SQLite for database queries and API-side event persistence.
- A separate SQLite authentication database for user accounts and sessions.

See [File reference](FILES.md).
