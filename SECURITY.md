# Security notes

## Current server exposure

The HTTP server binds to:

```text
127.0.0.1:8080
```

It is intended for local access. Do not expose it directly to an untrusted network or the public internet.

## Authentication

The application includes:
- Argon2 password hashing.
- Random session and password-reset tokens.
- Hashed token persistence.
- Session expiration.
- Password-reset session invalidation.
- Login failure limiting and temporary lockout.
- Viewer, Analyst and Admin roles.

The administrator password must be supplied through `EVAVX_ADMIN_PASSWORD` and must be at least 14 characters.

## Authorization

The current role policy includes:
- User management routes: Admin.
- BRAIN and timeline investigation routes: Analyst.
- Other protected read routes: Viewer.

Login, registration, verification and password recovery routes are separate from the protected API routes.

## Browser security

The frontend stores its authentication token in `sessionStorage`, not `localStorage`.

The server adds security response headers including:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy`
- `Cache-Control: no-store` for API responses

These controls do not replace a full security review. A Content Security Policy and hardened deployment configuration should be evaluated before broader exposure.

## Secrets and environment

- Never commit `.env`.
- Never commit SMTP credentials.
- Never paste real passwords into issue trackers or chat logs.
- Use unique credentials.
- Restrict access to authentication databases and runtime files.
- Keep backups protected.
- Rotate credentials if they are exposed.

`.env.example` is a configuration template. Supply environment variables to the running process; do not assume `.env` is automatically loaded.

## Detection limitations

Detection rules are heuristics. They can generate false positives and false negatives. Validate alerts with process, network, file and host context before taking action.

## Operational caution

The demo script deletes and recreates selected generated data files. Back up data before running it.

## Production readiness

The current project should be treated as an actively developed security platform, not as a certified endpoint detection product. Windows runtime validation, deployment hardening, broader integration tests and an independent security review remain necessary.
