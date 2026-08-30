#!/bin/bash
# gen-traffic.sh <scenario> <traffic_type> — generate test traffic through the
# VPN tunnel (plan_rust.md §7). Run after setup-netns.sh + strongSwan is up.
# Usage: ./gen-traffic.sh s1 voip
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "Usage: $0 <scenario> <traffic_type>" >&2
  echo "  traffic_type: voip | video | web | email | icmp | chat" >&2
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
    ip netns exec vpn-right iperf3 -s -p 5004 &
    ip netns exec vpn-left  iperf3 -c 10.0.0.2 -u -b 64k -l 160 -t 30 -p 5004
    ;;
  video)
    ip netns exec vpn-right iperf3 -s &
    ip netns exec vpn-left  iperf3 -c 10.0.0.2 -b 4M -t 30
    ;;
  web)
    for i in $(seq 1 50); do
      ip netns exec vpn-left curl -s http://10.0.0.2/ > /dev/null
      sleep $((RANDOM % 3))
    done
    ;;
  email)
    ip netns exec vpn-left swaks --to test@right --server 10.0.0.2 \
      --attach /tmp/testfile.txt --silent
    ;;
  icmp)
    ip netns exec vpn-left ping -c 100 -i 0.5 10.0.0.2
    ;;
  chat)
    ip netns exec vpn-right nc -lu 5005 &
    ip netns exec vpn-left bash -c '
      (while true; do echo "ping" | nc -u -w0 10.0.0.2 5005; sleep 30; done) &
      for i in $(seq 1 200); do
        echo "msg-$i" | nc -u -w0 10.0.0.2 5005
        sleep $(awk "BEGIN{print (RANDOM%1000)/500}")
      done'
    ;;
  *)
    echo "Unknown traffic type: $TRAFFIC" >&2
    echo "  traffic_type: voip | video | web | email | icmp | chat" >&2
    exit 1
    ;;
esac