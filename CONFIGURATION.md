# Configuration

## Detection rules

Linux:

```text
config/vxrules.json
```

Windows:

```text
config/windows_vxrules.json
```

The watcher loads the rules file passed as its third positional argument. Rules are heuristic detection logic. Review and tune them for the monitored environment.

## File integrity monitoring paths

Linux:

```text
config/fim_paths.json
```

Windows:

```text
config/windows_fim_paths.json
```

These files define paths monitored by the FIM collectors. Review the paths and permissions before enabling collection on a machine.

## IOC database

Default repository path:

```text
data/intel/iocs.json
```

The CLI `intel` command and incident analysis use this database. Keep IOC data current and track the provenance of indicators added to it.

## Environment variables

The supplied `.env.example` documents these variables:

| Variable | Purpose |
|---|---|
| `EVAVX_ADMIN_USER` | Initial administrator username |
| `EVAVX_ADMIN_PASSWORD` | Initial administrator password; minimum 14 characters |
| `EVAVX_AUTH_DB` | Authentication database path |
| `EVAVX_PUBLIC_BASE_URL` | Base URL used in verification/reset links |
| `EVAVX_ALLOW_REGISTRATION` | Controls public registration |
| `EVAVX_SMTP_HOST` | SMTP server |
| `EVAVX_SMTP_PORT` | SMTP port |
| `EVAVX_SMTP_USERNAME` | SMTP username |
| `EVAVX_SMTP_PASSWORD` | SMTP password |
| `EVAVX_SMTP_FROM` | Sender address |

`.env.example` is a template. Do not assume that a `.env` file is automatically loaded by the binaries. Supply variables through the process environment or your service manager.

For local development, export variables in the terminal before starting the server. The administrator password is required.

## Polling interval

The Linux and Windows watcher scripts use an interval in seconds. The Windows startup script reads `EVAVX_INTERVAL`, defaulting to 3 seconds. The Linux startup script also reads `EVAVX_INTERVAL`, defaulting to 3 seconds.

Shorter intervals can increase system load and event volume.

## Server address

The server currently binds to:

```text
127.0.0.1:8080
```

This is loopback-only. Changing it requires a deliberate server configuration and security review.
