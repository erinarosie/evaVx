# Development and testing

## Requirements

- Rust stable and Cargo.
- Git.
- Node.js for frontend JavaScript syntax validation.
- Linux for the current Linux watcher runtime.
- Windows 10 for Windows runtime validation.

## Build

```bash
cargo build -p evavx-core
```

Release build:

```bash
cargo build --release -p evavx-core --bins
```

## Test

```bash
cargo test -p evavx-core
```

Frontend syntax:

```bash
node --check console/app.js
```

Combined verification:

```bash
./scripts/verify.sh
```

## Windows cross-compilation

The Windows target used for the package is:

```text
x86_64-pc-windows-gnu
```

Build:

```bash
cargo build --release -p evavx-core --bins --target x86_64-pc-windows-gnu
```

Cross-compilation verifies that the source can be built for the target. It does not validate runtime behavior on Windows.

## Repository hygiene

Before committing:

```bash
git status --short
git diff --check
```

Review the diff before staging. Do not commit:
- `.env` or credentials.
- Live endpoint telemetry.
- Authentication databases.
- Private logs or sensitive backups.
- Local build output under `target/`.

## Contribution workflow

1. Create a focused branch.
2. Make a small, reviewable change.
3. Run the relevant tests.
4. Run `git diff --check`.
5. Review changed files and generated artifacts.
6. Commit with a descriptive message.

## Current license metadata

The Cargo manifest declares MIT, but the repository does not currently contain a `LICENSE` file. Add the full license text and confirm the copyright attribution before describing the repository as fully licensed.
