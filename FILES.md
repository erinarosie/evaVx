# Repository and runtime file reference

## Source code

| Path | Description |
|---|---|
| `Cargo.toml` | Workspace and package manifest |
| `Cargo.lock` | Locked Rust dependency versions |
| `core/Cargo.toml` | Core package manifest |
| `core/src/main.rs` | CLI entry point |
| `core/src/bin/evavx-watch.rs` | Continuous endpoint watcher |
| `core/src/bin/evavx-server.rs` | HTTP server and API |
| `core/src/auth/` | Authentication implementation |
| `core/src/agent/` | Linux process monitor |
| `core/src/network/` | Linux network monitor |
| `core/src/fim/` | Linux file integrity monitor |
| `core/src/windows_agent/` | Windows process/network collector |
| `core/src/windows_fim/` | Windows file integrity monitor |
| `core/src/detection/` | Detection rules and alert evaluation |
| `core/src/intel.rs` | IOC matching |
| `core/src/brain/` | Contextual incident analysis |
| `core/src/forensics/` | Timeline generation and replay |
| `core/src/process_graph/` | Process relationship graph |
| `core/src/reverse/` | File analysis |
| `core/src/database/` | SQLite event operations |
| `core/src/api_database/` | API event persistence |

## Configuration

| Path | Description |
|---|---|
| `config/vxrules.json` | Linux/general detection rules |
| `config/windows_vxrules.json` | Windows detection rules |
| `config/fim_paths.json` | Linux FIM paths |
| `config/windows_fim_paths.json` | Windows FIM paths |
| `.env.example` | Environment variable template |

## Console

| Path | Description |
|---|---|
| `console/index.html` | Main browser application page |
| `console/app.js` | Browser-side application logic |
| `console/style.css` | Browser styling |

## Scripts and packages

| Path | Description |
|---|---|
| `scripts/install.sh` | Linux installation |
| `scripts/start.sh` | Linux runtime startup |
| `scripts/verify.sh` | Build, test and JavaScript syntax checks |
| `scripts/demo.sh` | Synthetic event demonstration |
| `agents/windows/evavx-agent.ps1` | Windows agent-related PowerShell script |
| `dist/evavx-windows/` | Windows distribution directory |
| `dist/evavx-windows.zip` | Windows package archive |

## Linux installed application

```text
~/.local/opt/evavx/
├── target/release/
│   ├── evavx-server
│   └── evavx-watch
├── console/
├── config/
├── data/
│   ├── unified/
│   ├── intel/
│   └── auth/
└── scripts/
    └── start.sh
```

Launcher:

```text
~/.local/bin/evavx
```

## Linux runtime data

The installed start script uses `data/unified/` for the continuous platform runtime:

| File | Purpose |
|---|---|
| `events.jsonl` | Collected events |
| `alerts.jsonl` | Detection alerts |
| `timeline.json` | Forensic timeline |
| `process_graph.json` | Process relationship graph |
| `watcher.log` | Watcher output |

The Linux watcher also uses:

```text
data/live/fim_baseline.json
```

for its FIM baseline, relative to its working directory.

Authentication database:

```text
data/auth/users.db
```

IOC database:

```text
data/intel/iocs.json
```

## Windows runtime data

The Windows startup script uses:

```text
data/live/
```

Important files include:

- `events.jsonl`
- `alerts.jsonl`
- `timeline.json`
- `process_graph.json`
- `brain_report.json`
- `watcher.log`
- `server.log`
- `watcher-error.log`
- `server-error.log`
- `fim_baseline.json` / `windows_fim_baseline.json`

Authentication database:

```text
data/auth/users.db
```

IOC database:

```text
data/intel/iocs.json
```

## Data handling

Treat collected event files, alerts, authentication databases, logs and backups as potentially sensitive. Back them up before cleanup or demo operations. Do not commit live telemetry or credentials.
