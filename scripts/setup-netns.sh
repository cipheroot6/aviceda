#!/bin/bash
# setup-netns.sh — create two network namespaces + veth for demo traffic
# generation (plan_rust.md §7). Run as root: sudo ./scripts/setup-netns.sh
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"


echo "[+] Cleaning up previous namespaces and interfaces..."
ip netns exec vpn-left pkill -9 charon || true
ip netns exec vpn-right pkill -9 charon || true
ip netns exec vpn-left pkill -9 iperf3 || true
ip netns exec vpn-right pkill -9 iperf3 || true
ip netns exec vpn-left pkill -9 nc || true
ip netns exec vpn-right pkill -9 nc || true

ip link del veth-left 2>/dev/null || true
ip link del veth-right 2>/dev/null || true
ip link del veth-left-out 2>/dev/null || true
ip link del veth-right-out 2>/dev/null || true
ip link del br-vpn 2>/dev/null || true
ip netns del vpn-left 2>/dev/null || true
ip netns del vpn-right 2>/dev/null || true
sleep 1
ip netns del vpn-left 2>/dev/null || true
ip netns del vpn-right 2>/dev/null || true
sleep 1

echo "[+] Creating namespaces and bridge..."
ip netns add vpn-left
ip netns add vpn-right

ip link add br-vpn type bridge
ip link set br-vpn up

ip link add veth-left-out type veth peer name veth-left
ip link set veth-left netns vpn-left
ip link set veth-left-out master br-vpn
ip link set veth-left-out up

ip link add veth-right-out type veth peer name veth-right
ip link set veth-right netns vpn-right
ip link set veth-right-out master br-vpn
ip link set veth-right-out up

# IPv4 addresses
ip netns exec vpn-left  ip addr add 10.0.0.1/30 dev veth-left
ip netns exec vpn-right ip addr add 10.0.0.2/30 dev veth-right

# IPv6 addresses
ip netns exec vpn-left  ip addr add fd00::1/64 dev veth-left
ip netns exec vpn-right ip addr add fd00::2/64 dev veth-right

# Bring interfaces up
ip netns exec vpn-left  ip link set veth-left up
ip netns exec vpn-right ip link set veth-right up
ip netns exec vpn-left  ip link set lo up
ip netns exec vpn-right ip link set lo up

# IPv6 forwarding — required for Scenario 5 (IPv6 IPsec) to route
ip netns exec vpn-left  sysctl -w net.ipv6.conf.veth-left.forwarding=1
ip netns exec vpn-right sysctl -w net.ipv6.conf.veth-right.forwarding=1

echo "[+] Namespaces ready. Capture interface: veth-left"
echo "[+] IPv4: 10.0.0.1 ↔ 10.0.0.2"
echo "[+] IPv6: fd00::1  ↔ fd00::2"