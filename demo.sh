#!/usr/bin/env bash
set -e

cd "$(dirname "$0")/.."

echo "================================"
echo " evaVx DEMO GENERATION"
echo "================================"

mkdir -p data/demo data/windows_sim data/unified

rm -f data/demo/events.jsonl data/demo/alerts.jsonl
rm -f data/windows_sim/events.jsonl data/windows_sim/alerts.jsonl
rm -f data/unified/events.jsonl data/unified/alerts.jsonl
rm -f data/unified/timeline.json

echo "[1/5] Generating Linux events..."
cargo run -q -p evavx-core --bin evavx-core -- simulate \
    data/demo/events.jsonl 100

echo "[2/5] Generating Windows simulation events..."
cargo run -q -p evavx-core --bin evavx-core -- simulate-windows \
    data/windows_sim/events.jsonl 100

echo "[3/5] Running detection..."
cargo run -q -p evavx-core --bin evavx-core -- detect \
    data/demo/events.jsonl config/vxrules.json data/demo/alerts.jsonl

cargo run -q -p evavx-core --bin evavx-core -- detect \
    data/windows_sim/events.jsonl config/vxrules.json data/windows_sim/alerts.jsonl

echo "[4/5] Combining events and alerts..."
python3 - <<'PY'
import json
from pathlib import Path

sources = [
    Path("data/demo/events.jsonl"),
    Path("data/windows_sim/events.jsonl"),
]

events = {}
for source in sources:
    with source.open() as f:
        for line in f:
            if line.strip():
                event = json.loads(line)
                events[event["event_id"]] = event

output = Path("data/unified/events.jsonl")
with output.open("w") as f:
    for event in sorted(events.values(), key=lambda x: x["timestamp"]):
        f.write(json.dumps(event, separators=(",", ":")) + "\n")

alert_sources = [
    Path("data/demo/alerts.jsonl"),
    Path("data/windows_sim/alerts.jsonl"),
]

with Path("data/unified/alerts.jsonl").open("w") as f:
    for source in alert_sources:
        if source.exists():
            f.write(source.read_text())

print(f"Combined events: {len(events)}")
PY

echo "[5/5] Building forensic timeline..."
cargo run -q -p evavx-core --bin evavx-core -- forensics \
    data/unified/events.jsonl \
    data/unified/alerts.jsonl \
    data/unified/timeline.json

echo
echo "================================"
echo " evaVx DEMO READY"
echo "================================"
echo "Events:   $(wc -l < data/unified/events.jsonl)"
echo "Alerts:   $(wc -l < data/unified/alerts.jsonl)"
echo "Timeline: data/unified/timeline.json"
echo
echo "Start dashboard with: ./scripts/start.sh"
