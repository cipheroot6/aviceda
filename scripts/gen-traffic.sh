#!/bin/bash
# gen-traffic.sh <scenario> <traffic_type> — generate test traffic through the
# VPN tunnel (plan_rust.md §7). Run after setup-netns.sh + strongSwan is up.
# Usage: ./gen-traffic.sh s1 voip
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"


if [ $# -ne 2 ]; then
  echo "Usage: $0 <scenario> <traffic_type>" >&2
  echo "  traffic_type: voip | video | web | email | icmp | whatsapp" >&2
  exit 1
fi

SCENARIO=$1
TRAFFIC=$2

# Cleanup leftover background processes from previous runs
ip netns exec vpn-right pkill iperf3 || true
ip netns exec vpn-left pkill iperf3 || true
ip netns exec vpn-right pkill nc || true

case $TRAFFIC in
  voip)
    ip netns exec vpn-right iperf3 -s -p 5004 -1 &
    SERVER_PID=$!
    sleep 1
    timeout 10 ip netns exec vpn-left iperf3 -c 10.0.0.2 -u -b 64k -l 160 -t 5 -p 5004 || true
    kill $SERVER_PID 2>/dev/null || true
    wait $SERVER_PID 2>/dev/null || true
    ;;
  video)
    ip netns exec vpn-right iperf3 -s -p 5005 -1 &
    SERVER_PID=$!
    sleep 1
    timeout 10 ip netns exec vpn-left iperf3 -c 10.0.0.2 -b 4M -t 5 -p 5005 || true
    kill $SERVER_PID 2>/dev/null || true
    wait $SERVER_PID 2>/dev/null || true
    ;;
  web)
    # Start a simple HTTP server in the background
    ip netns exec vpn-right python3 -m http.server 80 &
    HTTP_PID=$!
    sleep 1
    for i in $(seq 1 10); do
      timeout 2 ip netns exec vpn-left curl -s http://10.0.0.2/ > /dev/null || true
      sleep $((RANDOM % 3))
    done
    kill $HTTP_PID 2>/dev/null || true
    wait $HTTP_PID 2>/dev/null || true
    ;;
  email)
    ip netns exec vpn-right nc -l 25 >/dev/null &
    NC_PID=$!
    sleep 1
    timeout 5 ip netns exec vpn-left swaks --to test@right --server 10.0.0.2 \
      --attach /tmp/testfile.txt --silent || true
    kill $NC_PID 2>/dev/null || true
    ;;
  icmp)
    timeout 10 ip netns exec vpn-left ping -c 10 -i 0.5 10.0.0.2 || true
    ;;
  whatsapp)
    # Simulate WhatsApp traffic on TCP 5222 (standard XMPP/WhatsApp port)
    ip netns exec vpn-right nc -l 5222 >/dev/null &
    SERVER_PID=$!
    ip netns exec vpn-left bash -c '
      for i in $(seq 1 40); do
        echo "wa-msg-$i" | timeout 1 nc -w0 10.0.0.2 5222
        sleep 0.1
      done' || true
    kill $SERVER_PID 2>/dev/null || true
    ;;
  *)
    echo "Unknown traffic type: $TRAFFIC" >&2
    echo "  traffic_type: voip | video | web | email | icmp | whatsapp" >&2
    exit 1
    ;;
esac