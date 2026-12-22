# Windows deployment guide

## Package contents

The Windows distribution is located at:

```text
dist/evavx-windows/
```

It contains:
- `bin/evavx-server.exe`
- `bin/evavx-watch.exe`
- `config/windows_vxrules.json`
- `config/windows_fim_paths.json`
- `data/intel/iocs.json`
- `scripts/start.ps1`
- `Install-EvaVx.ps1`
- `console/` browser assets

The ZIP distribution is `dist/evavx-windows.zip`.

## Install

1. Copy the ZIP to a Windows 10 or later 64-bit machine.
2. Extract it.
3. Open PowerShell in the extracted `evavx-windows` folder.
4. Run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Install-EvaVx.ps1
```

The destination is:

```text
$env:LOCALAPPDATA\Programs\evaVx
```

## Set administrator password

In the same PowerShell session used to start evaVx:

```powershell
$env:EVAVX_ADMIN_PASSWORD = "ReplaceWithAUniqueLongPassword"
```

Use a unique value with at least 14 characters. Do not put real credentials in scripts or source control.

## Start

```powershell
& "$env:LOCALAPPDATA\Programs\evaVx\scripts\start.ps1"
```

Open the local console:

```text
http://127.0.0.1:8080
```

## Runtime files

Windows runtime data is stored under:

```text
%LOCALAPPDATA%\Programs\evaVx\data\live
```

Authentication data is under:

```text
%LOCALAPPDATA%\Programs\evaVx\data\auth
```

## Windows collection

The Windows watcher contains code for:
- Process monitoring using PowerShell CIM process information.
- TCP and UDP endpoint collection.
- Process attribution for observed network endpoints.
- File integrity monitoring for configured paths.
- Detection evaluation.
- Process graph generation.
- Forensic timeline updates.
- BRAIN incident analysis using the IOC database.

Windows detection rules are heuristic and may produce false positives.

## Validation status

The Windows binaries have been cross-compiled and packaged, and the PowerShell scripts have undergone syntax validation.

**A successful cross-compile does not prove successful execution on Windows.** The following still require Windows 10 runtime testing:
- Installation and startup.
- Required runtime DLL availability.
- Process and network telemetry collection.
- FIM permissions and baseline behavior.
- Authentication and email verification.
- API and browser console behavior.
- Clean shutdown and log output.

Do not use this package for production monitoring until these checks pass.
