#!/usr/bin/env bash
set -e

cd "$(dirname "$0")/.."

echo "===== BUILDING evaVx ====="
cargo build -p evavx-core

echo "===== RUNNING RUST TESTS ====="
cargo test -p evavx-core

echo "===== CHECKING DASHBOARD JAVASCRIPT ====="
node --check console/app.js

echo "===== VERIFICATION COMPLETE ====="
