#!/bin/bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"


# This script simulates an attacker sending a malicious IKEv1 Aggressive Mode
# packet over the live VPN network interface.

echo "[!] Launching VPN Attacker Simulation..."
# We run it directly in the host namespace so it can inject into br-vpn
sudo python3 "$ROOT_DIR/scripts/attacker.py"
