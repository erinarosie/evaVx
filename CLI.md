# CLI reference

The CLI executable is the `evavx-core` package binary.

Run commands from the repository root:

```bash
cargo run -p evavx-core -- <command> [arguments]
```

After building, the executable is:

```text
target/debug/evavx-core
```

or:

```text
target/release/evavx-core
```

## Commands

### ingest

Process a JSON event and append the normalized event to JSONL storage.

```bash
cargo run -p evavx-core -- ingest input.json output.jsonl
```

Arguments:
- `input.json`: one input event in JSON format.
- `output.jsonl`: destination event file.

### query

Read JSONL events and apply filters.

```bash
cargo run -p evavx-core -- query data/events.jsonl
cargo run -p evavx-core -- query data/events.jsonl --severity high
cargo run -p evavx-core -- query data/events.jsonl --platform linux
cargo run -p evavx-core -- query data/events.jsonl --category process --type process_started
cargo run -p evavx-core -- query data/events.jsonl --hostname workstation-01
```

Supported filters:

| Filter | Accepted value |
|---|---|
| `--severity` | `informational`, `low`, `medium`, `high`, `critical` |
| `--platform` | `linux`, `windows` |
| `--category` | Exact category string |
| `--type` | Exact event type |
| `--hostname` | Exact hostname |

Each filter must be followed by a value. Multiple filters are combined.

### monitor (Linux)

Start the Linux process monitor:

```bash
cargo run -p evavx-core -- monitor data/live/events.jsonl 3
```

The final argument is the polling interval in seconds.

### network (Linux)

Start the Linux network socket monitor:

```bash
cargo run -p evavx-core -- network data/live/events.jsonl 3
```

### db-import

Import JSONL events into a SQLite database:

```bash
cargo run -p evavx-core -- db-import data/live/events.jsonl data/evavx.db
```

### db-query

Read events from SQLite:

```bash
cargo run -p evavx-core -- db-query data/evavx.db
```

### detect

Evaluate events against a rule file and write alerts:

```bash
cargo run -p evavx-core -- detect data/live/events.jsonl config/vxrules.json data/live/alerts.jsonl
```

Arguments:
1. Input events JSONL.
2. Detection rules JSON.
3. Output alerts JSONL.

### intel

Search the IOC database for a value:

```bash
cargo run -p evavx-core -- intel data/intel/iocs.json ip 8.8.8.8
```

Arguments: IOC database, IOC type, IOC value.

The match depends on the contents and supported types in the IOC database.

### analyze

Analyze a file:

```bash
cargo run -p evavx-core -- analyze /path/to/file
```

Use only files you are authorized to examine. File analysis output is an assessment, not a guarantee that a file is safe or malicious.

### brain

Generate contextual incident analysis:

```bash
cargo run -p evavx-core -- brain data/live/events.jsonl data/live/alerts.jsonl data/intel/iocs.json
```

The command prints a JSON report to standard output.

### forensics

Create a forensic timeline:

```bash
cargo run -p evavx-core -- forensics data/live/events.jsonl data/live/alerts.jsonl data/live/timeline.json
```

### replay

Replay a previously generated timeline:

```bash
cargo run -p evavx-core -- replay data/live/timeline.json
```

### simulate

Generate synthetic Linux-oriented test events:

```bash
cargo run -p evavx-core -- simulate data/demo/events.jsonl 100
```

The count must be a positive integer.

### simulate-windows

Generate synthetic Windows test events:

```bash
cargo run -p evavx-core -- simulate-windows data/windows_sim/events.jsonl 100
```

This generates test data. It does not collect telemetry from a real Windows machine.

## Continuous binaries

The CLI is separate from the continuous watcher and HTTP server.

Build all binaries:

```bash
cargo build --release -p evavx-core --bins
```

Linux watcher:

```bash
target/release/evavx-watch data/live/events.jsonl data/live/alerts.jsonl config/vxrules.json 3 data/live/timeline.json data/live/process_graph.json
```

The Linux watcher also uses the configured FIM paths and a baseline at `data/live/fim_baseline.json`.

The Windows watcher accepts these positional arguments:

```text
evavx-watch.exe <events> <alerts> <rules> <interval> <timeline> <process_graph> <iocs> <brain_report>
```

Use the supplied Windows startup script for normal package operation.

## Help

Running the CLI without a valid command prints its usage information.
