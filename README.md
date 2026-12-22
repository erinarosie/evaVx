# evaVx

**Unified Cybersecurity Intelligence Platform**

evaVx is a Rust-based endpoint monitoring and security investigation platform. It collects endpoint events, evaluates detection rules, stores security telemetry, and provides investigation data through a local API and web console.

> **Project status:** Active development. Linux installation and runtime have been exercised. Windows binaries have been cross-compiled and packaged, but Windows 10 runtime validation is still pending. Do not treat this release as production-certified.

## Capabilities

- Linux process monitoring.
- Linux network socket monitoring and process attribution.
- Linux file integrity monitoring (FIM).
- Windows process, network, and file integrity collection code.
- JSONL event ingestion and storage.
- SQLite event import and querying.
- Rule-based detection and alert generation.
- IOC matching.
- File analysis.
- BRAIN contextual incident analysis.
- Process relationship graph.
- Forensic timeline generation and replay.
- Authenticated HTTP API and browser console.
- Linux and Windows launch scripts and packages.

Detection rules are heuristic signals. An alert is an investigation lead, not proof that a process or file is malicious.

## Repository layout

| Path | Purpose |
|---|---|
| `core/src/` | Rust application source |
| `core/src/main.rs` | CLI entry point |
| `core/src/bin/evavx-watch.rs` | Continuous endpoint watcher |
| `core/src/bin/evavx-server.rs` | HTTP API and web server |
| `config/` | Detection rules and FIM paths |
| `console/` | Browser interface assets |
| `scripts/` | Linux install, start, demo and verification scripts |
| `agents/windows/` | Windows agent-related scripts |
| `dist/evavx-windows/` | Windows distribution directory |
| `dist/evavx-windows.zip` | Windows distribution archive |
| `data/` | Local event, alert, intelligence and runtime data |
| `docs/` | Project documentation |

See [Repository file reference](docs/FILES.md) for detailed paths.

## Requirements

### Linux development

- 64-bit Linux.
- Rust stable and Cargo.
- Git.
- Node.js for checking the browser JavaScript.
- PowerShell is not required for Linux operation.

### Windows package

- Windows 10 or later, 64-bit.
- PowerShell.
- Required MinGW runtime DLLs if they are not already available on the system.

## Build and verify

```bash
cargo build --release -p evavx-core --bins
cargo test -p evavx-core
node --check console/app.js
```

Or run:

```bash
./scripts/verify.sh
```

## Run the Linux platform

Build the release binaries:

```bash
cargo build --release -p evavx-core --bins
```

Install:

```bash
./scripts/install.sh
```

Start:

```bash
evavx
```

Open the local console:

```text
http://127.0.0.1:8080
```

The Linux installer places the application under:

```text
~/.local/opt/evavx
```

The launcher is:

```text
~/.local/bin/evavx
```

See [Linux installation](docs/INSTALLATION.md) and [Operations](docs/OPERATIONS.md).

## CLI quick reference

Run the CLI from the repository:

```bash
cargo run -p evavx-core -- <command> [arguments]
```

Examples:

```bash
# Generate 100 synthetic Linux events
cargo run -p evavx-core -- simulate data/demo/events.jsonl 100

# Query high-severity events
cargo run -p evavx-core -- query data/demo/events.jsonl --severity high

# Run detection rules
cargo run -p evavx-core -- detect data/demo/events.jsonl config/vxrules.json data/demo/alerts.jsonl

# Match an IOC
cargo run -p evavx-core -- intel data/intel/iocs.json ip 8.8.8.8

# Analyze a file
cargo run -p evavx-core -- analyze /path/to/file

# Generate a forensic timeline
cargo run -p evavx-core -- forensics data/demo/events.jsonl data/demo/alerts.jsonl data/demo/timeline.json
```

Full syntax and examples: [CLI reference](docs/CLI.md).

## Windows package

The Windows distribution is in:

```text
dist/evavx-windows/
```

The ZIP archive is:

```text
dist/evavx-windows.zip
```

Extract the archive on Windows, open PowerShell in the extracted `evavx-windows` directory, and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install-EvaVx.ps1
```

Set the initial administrator password in the PowerShell session before starting:

```powershell
$env:EVAVX_ADMIN_PASSWORD = "ReplaceWithAUniqueLongPassword"
```

Start using the installed script shown by the installer. The default local console URL is:

```text
http://127.0.0.1:8080
```

**Windows runtime validation is pending.** See [Windows guide](docs/WINDOWS.md).

## Security

- The server currently binds to `127.0.0.1:8080`.
- Protected API routes require authentication.
- Passwords are hashed using Argon2.
- Session and password-reset tokens are stored as hashes.
- The frontend stores its login token in `sessionStorage`.
- Do not expose this development server directly to an untrusted network.
- Do not commit `.env`, credentials, private keys, or real sensitive telemetry.

See [Security notes](docs/SECURITY.md).

## Documentation

- [Installation](docs/INSTALLATION.md)
- [CLI reference](docs/CLI.md)
- [Operations and scripts](docs/OPERATIONS.md)
- [Architecture and data flow](docs/ARCHITECTURE.md)
- [Configuration](docs/CONFIGURATION.md)
- [Repository file reference](docs/FILES.md)
- [Windows guide](docs/WINDOWS.md)
- [Security notes](docs/SECURITY.md)
- [Development and testing](docs/DEVELOPMENT.md)
- [Known limitations](docs/LIMITATIONS.md)

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE) for the full license text.
