# Operations and scripts

## Linux scripts

### scripts/install.sh

Installs the release server and watcher binaries, configuration, runtime starter script, and browser console into:

```text
~/.local/opt/evavx/
```

Creates:

```text
~/.local/bin/evavx
```

Build binaries before running the installer:

```bash
cargo build --release -p evavx-core --bins
./scripts/install.sh
```

Re-run the installer after updating binaries, configuration, or console assets.

### scripts/start.sh

Starts the continuous watcher in the background and the HTTP server in the foreground.

The script uses the installed application directory when launched through the installed launcher. Runtime files are stored under `data/unified/` in that application directory.

Start:

```bash
evavx
```

Stop: press Ctrl+C in the terminal running the launcher.

### scripts/verify.sh

Runs the project build, Rust test suite and JavaScript syntax check:

```bash
./scripts/verify.sh
```

### scripts/demo.sh

Generates synthetic Linux and Windows events, runs detection, combines generated data and creates a forensic timeline.

**Warning:** this script deletes and recreates several files under `data/demo/`, `data/windows_sim/`, and `data/unified/`. Back up anything important before running it. Do not run it against live production data.

Run:

```bash
./scripts/demo.sh
```

## Windows scripts

### Install-EvaVx.ps1

Copies the Windows package into:

```text
%LOCALAPPDATA%\Programs\evaVx
```

Run from the extracted package directory:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install-EvaVx.ps1
```

### scripts/start.ps1

Creates the Windows runtime directories, starts the Windows watcher and server, and monitors their process lifetimes. The script stops the child processes when it exits.

Start:

```powershell
& "$env:LOCALAPPDATA\Programs\evaVx\scripts\start.ps1"
```

## GUI access

The browser console is served by the same local HTTP server as the API.

Open:

```text
http://127.0.0.1:8080
```

Do not open `console/index.html` directly as a file. The server provides the API and the static console assets from the same origin.

## API availability check

```bash
curl -i http://127.0.0.1:8080/api/status
```

The status endpoint is protected by authentication. An unauthenticated `401` response means the server answered and the authentication middleware rejected the request. It does not mean the server is offline.

## Runtime process model

Linux:
- `evavx-watch` runs continuously in the background.
- `evavx-server` runs in the foreground.
- The start script manages the watcher process when the foreground server exits.

Windows:
- `start.ps1` starts the watcher and server as child processes.
- The script monitors both and cleans them up when it exits.

## Logs

Linux installed runtime:
- `data/unified/watcher.log`

Windows package runtime:
- `data/live/watcher.log`
- `data/live/server.log`
- `data/live/watcher-error.log`
- `data/live/server-error.log`

See [File reference](FILES.md) for the full runtime layout.
