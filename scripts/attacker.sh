#!/bin/bash
set -euo pipefail

# This script simulates an attacker sending a malicious IKEv1 Aggressive Mode
# packet over the live VPN network interface.

echo "[!] Launching VPN Attacker Simulation..."
# We run it directly in the host namespace so it can inject into br-vpn
sudo python3 "$(dirname "$0")/attacker.py"
