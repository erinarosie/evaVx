#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$HOME/.local/opt/evavx"
BIN="$APP/target/release"
LAUNCHER="$HOME/.local/bin/evavx"

echo "================================"
echo " Installing evaVx for Linux"
echo "================================"

for binary in evavx-server evavx-watch; do
    if [[ ! -x "$ROOT/target/release/$binary" ]]; then
        echo "ERROR: Missing release binary: $binary"
        echo "Build with: cargo build --release -p evavx-core --bins"
        exit 1
    fi
done

[[ -d "$ROOT/console" ]] || { echo "ERROR: Missing console directory"; exit 1; }

for file in config/vxrules.json config/fim_paths.json data/intel/iocs.json; do
    [[ -f "$ROOT/$file" ]] || {
        echo "ERROR: Missing required file: $file"
        exit 1
    }
done

echo "[1/4] Creating installation directories..."
mkdir -p "$BIN" "$APP/config" "$APP/data/intel" \
         "$APP/data/unified" "$APP/data/auth" "$APP/console" \
         "$HOME/.local/bin"

echo "[2/4] Installing release binaries..."
install -m 755 "$ROOT/target/release/evavx-server" "$BIN/evavx-server"
install -m 755 "$ROOT/target/release/evavx-watch" "$BIN/evavx-watch"

echo "[3/4] Installing configuration and runtime..."
install -m 644 "$ROOT/config/vxrules.json" "$APP/config/vxrules.json"
install -m 644 "$ROOT/config/fim_paths.json" "$APP/config/fim_paths.json"
install -m 644 "$ROOT/data/intel/iocs.json" "$APP/data/intel/iocs.json"
cp -a "$ROOT/console/." "$APP/console/"
install -m 755 "$ROOT/scripts/start.sh" "$APP/scripts-start.tmp"
mkdir -p "$APP/scripts"
mv "$APP/scripts-start.tmp" "$APP/scripts/start.sh"

# Import existing runtime data only on first installation.
if [[ ! -f "$APP/data/unified/events.jsonl" && -f "$ROOT/data/unified/events.jsonl" ]]; then
    cp -a "$ROOT/data/unified/." "$APP/data/unified/"
fi

if [[ ! -f "$APP/data/auth/users.db" && -f "$ROOT/data/auth/users.db" ]]; then
    cp -a "$ROOT/data/auth/." "$APP/data/auth/"
fi

echo "[4/4] Creating application launcher..."
cat > "$LAUNCHER" <<'LAUNCH'
#!/usr/bin/env bash
set -Eeuo pipefail
APP="$HOME/.local/opt/evavx"
exec "$APP/scripts/start.sh" "$@"
LAUNCH

chmod 755 "$LAUNCHER"

echo
echo "evaVx Linux installation completed."
echo "Application: $APP"
echo "Launcher:    $LAUNCHER"
echo
echo "Start evaVx with: evavx"
echo "If ~/.local/bin is not in PATH, run: ~/.local/bin/evavx"
