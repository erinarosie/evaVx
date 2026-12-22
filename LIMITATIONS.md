# Known limitations and validation status

This document separates implemented code from behavior that still needs validation.

## Linux

Previously exercised:
- Release binaries build.
- Rust test suite has passed in the development environment.
- Linux watcher has generated endpoint events.
- Process, network and FIM collection have been exercised.
- Detection, alerts, process graph and timeline generation have been exercised.
- Local API server has started and returned HTTP responses.
- Authentication middleware and security response headers have been checked.
- Linux installer and launcher have been exercised.

Still worth validating after documentation/package changes:
- Clean installation on a fresh Linux account.
- Upgrade behavior while preserving existing runtime data.
- Reboot and restart behavior.
- Long-running stability and resource usage.
- Recovery from malformed or partially written data files.

## Windows

Implemented/package evidence:
- Windows process/network collector code exists.
- Windows FIM collector code exists.
- Windows detection rules and FIM paths exist.
- Windows watcher and server binaries have been cross-compiled.
- Windows package and PowerShell startup scripts exist.

Not yet confirmed on a real Windows 10 machine:
- Installer execution.
- Runtime DLL dependencies.
- Watcher startup and shutdown.
- Real process/network/FIM telemetry.
- File and directory permission behavior.
- Authentication and email delivery.
- Browser console and API behavior.
- Long-running stability.

## Detection and analysis

- Rules are heuristic and can produce false positives.
- IOC matches depend on the contents and quality of the IOC database.
- File analysis and BRAIN reports are investigative aids, not guarantees.
- Synthetic Windows events are test fixtures, not real endpoint telemetry.

## Deployment and security

- Server binds to loopback only.
- No production reverse-proxy or TLS deployment is included in the current local setup.
- Broader deployment hardening and independent security review remain outstanding.
- The repository has no `LICENSE` file even though Cargo metadata declares MIT.

## Project completion

Do not use a single percentage as a substitute for a test matrix. The remaining work is primarily validation and hardening: especially Windows 10 runtime testing, clean-install testing, long-duration monitoring, and production deployment review.
