#!/bin/bash
# setup-netns.sh — create two network namespaces + veth for demo traffic
# generation (plan_rust.md §7). Run as root: sudo ./scripts/setup-netns.sh
set -euo pipefail

ip netns add vpn-left
ip netns add vpn-right
ip link add veth-left type veth peer name veth-right
ip link set veth-left netns vpn-left
ip link set veth-right netns vpn-right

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