#!/bin/bash
# start.sh — one-command demo startup (plan_rust.md §13).
# Builds the Rust extension (maturin develop --release), then starts the
# backend (uvicorn :8000) and dashboard (npm :3000) in the background.
# Stop everything with Ctrl+C.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export NEXT_TELEMETRY_DISABLED=1

# Authenticate sudo in the foreground so the background backend process doesn't get stuck
echo "[+] Requesting administrative privileges for packet capture..."
sudo -v


# 1. Build the Rust extension — release build required for demo-day performance.
# First make this idempotent: a previously-started backend holds the compiled
# `.so` open, and NIP/tmp leftovers from an aborted install both make the
# rebuild fail. Stop the old backend and clear any stale `~*_parser` leftovers
# before/after building.
sudo pkill -f 'uvicorn main:app' 2>/dev/null || true
sleep 1

clear_leftovers() {
  find "$ROOT"/.venv/lib/ -maxdepth 3 -name '~*_parser' -type d -exec sudo rm -rf {} + 2>/dev/null || true
  find "$ROOT"/.venv/lib/ -maxdepth 3 -name '~*_parser-*.dist-info' -type d -exec sudo rm -rf {} + 2>/dev/null || true
}

echo "[+] Building vpn_parser (maturin develop --release)..."
clear_leftovers
(cd vpn_parser && export VIRTUAL_ENV="$ROOT/.venv" && source "$ROOT/.venv/bin/activate" && maturin develop --release)
clear_leftovers

# 2. Start backend + dashboard in the background
echo "[+] Starting backend on :8000 (requires sudo for packet capture)..."
# Use the ABSOLUTE venv path: the previous relative `../.venv` under sudo made
# Python see `/backend/../.venv` as sys.prefix, emitting a RuntimeWarning and
# risking C-extension import failures (crash) on non-root setups.
(cd backend && exec sudo "$ROOT/.venv/bin/python" -m uvicorn main:app --host 0.0.0.0 --port 8000) &
BACKEND_PID=$!

echo "[+] Starting dashboard on :3000 ..."
(cd dashboard && exec npm run dev) &
DASHBOARD_PID=$!

cleanup() {
  echo "[+] Stopping backend + dashboard..."
  sudo kill "$BACKEND_PID" 2>/dev/null || true
  kill "$DASHBOARD_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[+] Dashboard: http://localhost:3000"
echo "[+] Backend:   http://localhost:8000"
echo "[+] Press Ctrl+C to stop."

wait