#!/bin/bash
# start.sh — one-command demo startup (plan_rust.md §13).
# Builds the Rust extension (maturin develop --release), then starts the
# backend (uvicorn :8000) and dashboard (npm :3000) in the background.
# Stop everything with Ctrl+C.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# 1. Build the Rust extension — release build required for demo-day performance
echo "[+] Building vpn_parser (maturin develop --release)..."
(cd vpn_parser && source ../.venv/bin/activate && PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 maturin develop --release)

# 2. Start backend + dashboard in the background
echo "[+] Starting backend on :8000 ..."
(cd backend && source ../.venv/bin/activate && exec uvicorn main:app --port 8000 --reload) &
BACKEND_PID=$!

echo "[+] Starting dashboard on :3000 ..."
(cd dashboard && exec npm run dev) &
DASHBOARD_PID=$!

cleanup() {
  echo "[+] Stopping backend + dashboard..."
  kill "$BACKEND_PID" "$DASHBOARD_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[+] Dashboard: http://localhost:3000"
echo "[+] Backend:   http://localhost:8000"
echo "[+] Press Ctrl+C to stop."

wait