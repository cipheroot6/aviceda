#!/bin/bash
# capture-progress.sh — ESP traffic dataset capture with a live progress bar.
# Usage: sudo ./capture-progress.sh [samples_per_class]
#
# Mirrors scripts/capture-dataset.sh (tcpdump in vpn-left netns + gen-traffic.sh)
# but renders a single-line progress bar showing class, sample index, percentage
# and elapsed time. Prereqs: setup-netns.sh + setup-ipsec.sh run and SA up.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"


if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (or with sudo)."
  exit 1
fi

SAMPLES=${1:-200}
OUT_DIR="dataset/esp_traffic/raw_pcaps"
mkdir -p "$OUT_DIR"

CLASSES=("voip" "video" "web" "email" "icmp" "chat")
SCENARIO="s1"
TOTAL=$(( ${#CLASSES[@]} * SAMPLES ))
DONE=0
START_TS=$(date +%s)

progress() {
  local pct=$(( DONE * 100 / TOTAL ))
  local elapsed=$(( $(date +%s) - START_TS ))
  local bar_size=30
  local filled=$(( pct * bar_size / 100 ))
  local empty=$(( bar_size - filled ))
  local bar
  bar=$(printf "%${filled}s" '' | tr ' ' '#')
  bar+=$(printf "%${empty}s" '' | tr ' ' '-')
  printf "\r[%s/%s] %s %s/%s %s%% [%s] %02d:%02d " \
    "${CLASSES[$CLASS_IDX]}" "$SAMPLES" "${CLASSES[$CLASS_IDX]}" "$i" "$SAMPLES" \
    "$pct" "$bar" $(( elapsed / 60 )) $(( elapsed % 60 ))
}

echo "[*] ESP dataset capture ($TOTAL pcaps, $SAMPLES/class) -> $OUT_DIR"
echo "[*] Trailing processes (iperf3/http/nc) from prior runs will be reused by gen-traffic.sh"

for ((CLASS_IDX=0; CLASS_IDX<${#CLASSES[@]}; CLASS_IDX++)); do
  traffic_class="${CLASSES[$CLASS_IDX]}"
  for ((i=1; i<=SAMPLES; i++)); do
    PCAP_FILE="$OUT_DIR/${traffic_class}_${i}.pcap"

    # Start tcpdump detached so it never inherits this terminal's stdout pipe
    ip netns exec vpn-left tcpdump -i veth-left -w "$PCAP_FILE" -U -q \
      >/dev/null 2>&1 < /dev/null &
    TCPDUMP_PID=$!
    sleep 1

    # gen-traffic.sh backgrounds iperf3/http/nc; ensure its child processes
    # get their stdout detached so the tool/terminal is never held open.
    bash ./scripts/gen-traffic.sh "$SCENARIO" "$traffic_class" >/dev/null 2>&1 || true

    sleep 1
    kill "$TCPDUMP_PID" 2>/dev/null || true
    wait "$TCPDUMP_PID" 2>/dev/null || true

    DONE=$(( DONE + 1 ))
    progress
  done
done

printf "\n[*] Capture complete: %d pcaps in %s\n" "$DONE" "$OUT_DIR"
