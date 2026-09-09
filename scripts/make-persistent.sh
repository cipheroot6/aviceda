#!/bin/bash
# make-persistent.sh — Creates a systemd service to automatically set up
# the VPN Analyzer namespaces and IPsec tunnels on boot.
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (use sudo)"
  exit 1
fi

SERVICE_FILE="/etc/systemd/system/vpn-analyzer-netns.service"
# Get the absolute path to the repository root
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

SCRIPTS_DIR="/opt/vpn-analyzer/scripts"

echo "[+] Copying scripts to root-owned directory..."
mkdir -p "$SCRIPTS_DIR"
cp "$ROOT_DIR/scripts/setup-netns.sh" "$SCRIPTS_DIR/"
cp "$ROOT_DIR/scripts/setup-ipsec.sh" "$SCRIPTS_DIR/"
chown -R root:root "$SCRIPTS_DIR"
chmod -R 755 "$SCRIPTS_DIR"

echo "[+] Creating systemd service at $SERVICE_FILE..."

cat <<EOF > "$SERVICE_FILE"
[Unit]
Description=VPN Analyzer Network Namespaces & IPsec Setup
After=network.target

[Service]
Type=oneshot
ExecStart=/bin/bash $SCRIPTS_DIR/setup-netns.sh
ExecStartPost=/bin/bash $SCRIPTS_DIR/setup-ipsec.sh
RemainAfterExit=yes
ProtectHome=read-only
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF

echo "[+] Reloading systemd daemons..."
systemctl daemon-reload

echo "[+] Enabling service to start on boot..."
systemctl enable vpn-analyzer-netns.service

echo "[+] Starting the service now..."
systemctl start vpn-analyzer-netns.service

echo "[+] Done! The test environment will now start automatically every time you reboot."
echo "[+] You can check its status anytime with: systemctl status vpn-analyzer-netns.service"
