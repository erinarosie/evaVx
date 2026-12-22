# Installation

## Linux

### Requirements

- 64-bit Linux.
- Rust stable and Cargo.
- Release binaries built from this repository.

### Build

From the repository root:

```bash
cargo build --release -p evavx-core --bins
```

The platform binaries are produced under:

```text
target/release/evavx-server
target/release/evavx-watch
```

### Install

```bash
./scripts/install.sh
```

The installer copies the release binaries, configuration, runtime starter script and web console into:

```text
~/.local/opt/evavx/
```

It creates the launcher:

```text
~/.local/bin/evavx
```

If `~/.local/bin` is not in `PATH`, invoke it directly:

```bash
~/.local/bin/evavx
```

### Configure the administrator password

The server requires `EVAVX_ADMIN_PASSWORD` with a minimum length of 14 characters.

In zsh:

```zsh
read -rs "EVAVX_ADMIN_PASSWORD?Set evaVx admin password: "
echo
export EVAVX_ADMIN_PASSWORD
```

In Bash:

```bash
read -rsp "Set evaVx admin password: " EVAVX_ADMIN_PASSWORD
echo
export EVAVX_ADMIN_PASSWORD
```

Keep the password in the environment of the terminal that launches evaVx. Do not paste it into source files or commit it.

### Start

```bash
evavx
```

Open:

```text
http://127.0.0.1:8080
```

Keep the terminal open while using the application. The launcher starts the watcher and server processes. Press Ctrl+C in the launcher terminal to stop the foreground application and its watcher.

### Installed locations

```text
~/.local/opt/evavx/
├── target/release/
│   ├── evavx-server
│   └── evavx-watch
├── console/
├── config/
├── data/
└── scripts/
    └── start.sh
```

The launcher is outside the application directory at `~/.local/bin/evavx`.

## Windows

### Requirements

- Windows 10 or later, 64-bit.
- PowerShell.
- Required MinGW runtime DLLs if missing from the Windows environment.

### Extract

Copy `dist/evavx-windows.zip` to the Windows machine and extract it.

Open PowerShell in the extracted `evavx-windows` directory.

### Install

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install-EvaVx.ps1
```

The installer copies the package into:

```text
$env:LOCALAPPDATA\Programs\evaVx
```

### Configure the administrator password

In the PowerShell session:

```powershell
$env:EVAVX_ADMIN_PASSWORD = "ReplaceWithAUniqueLongPassword"
```

Use a unique password of at least 14 characters. The variable must be present in the environment of the process starting the server.

### Start

```powershell
& "$env:LOCALAPPDATA\Programs\evaVx\scripts\start.ps1"
```

Open:

```text
http://127.0.0.1:8080
```

The Windows package is cross-compiled. Actual Windows 10 runtime behavior still needs to be tested.

## Important

The server binds to loopback only. This guide describes local development and testing, not a hardened multi-user network deployment.
