#!/bin/bash
# setup-netns.sh — create two network namespaces + veth for demo traffic
# generation (plan.md §11). Run as root: sudo ./scripts/setup-netns.sh
set -e

ip netns add vpn-left
ip netns add vpn-right
ip link add veth-left type veth peer name veth-right
ip link set veth-left netns vpn-left
ip link set veth-right netns vpn-right
ip netns exec vpn-left  ip addr add 10.0.0.1/30 dev veth-left
ip netns exec vpn-right ip addr add 10.0.0.2/30 dev veth-right
ip netns exec vpn-left  ip link set veth-left up
ip netns exec vpn-right ip link set veth-right up
ip netns exec vpn-left  ip link set lo up
ip netns exec vpn-right ip link set lo up

echo "[+] Namespaces ready. Capture interface: veth-left"
