#!/bin/bash
# capture-dataset.sh — Automates the capturing of real ESP traffic using the testbed
# Usage: ./capture-dataset.sh [samples_per_class]

set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TCDUMP_PID=""
trap '[ -n "$TCPDUMP_PID" ] && kill "$TCPDUMP_PID" 2>/dev/null || true' EXIT INT TERM

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (or with sudo) because we need to run 'ip netns exec' and 'tcpdump'."
  exit 1
fi

SAMPLES=${1:-200} # Default to 200 samples per class if not provided
OUT_DIR="dataset/esp_traffic/raw_pcaps"
mkdir -p "$OUT_DIR"

CLASSES=("voip" "video" "web" "email" "icmp" "chat")
SCENARIO="s1" # Use Scenario 1 (Gold Standard) to ensure we're capturing standard ESP traffic

echo "[*] Starting ESP Traffic Dataset Capture..."
echo "[*] Capturing $SAMPLES samples per class."

for traffic_class in "${CLASSES[@]}"; do
    echo "[+] Capturing class: $traffic_class"
    
    for i in $(seq 1 $SAMPLES); do
        PCAP_FILE="$OUT_DIR/${traffic_class}_${i}.pcap"
        
        # Start tcpdump in the background
        # We capture on veth-left because that's where the IPsec traffic is visible
        ip netns exec vpn-left tcpdump -i veth-left -w "$PCAP_FILE" -U -q > /dev/null 2>&1 &
        TCPDUMP_PID=$!
        
        # Give tcpdump a moment to initialize
        sleep 1
        
        # Generate the traffic
        ./scripts/gen-traffic.sh $SCENARIO $traffic_class
        
        # Wait a moment for trailing packets
        sleep 1
        
        # Kill tcpdump
        kill "$TCPDUMP_PID"
        wait "$TCPDUMP_PID" 2>/dev/null || true
        
        echo "  -> Saved $PCAP_FILE ($i/$SAMPLES)"
    done
done

echo "[*] Dataset capture complete. Files saved in $OUT_DIR."
