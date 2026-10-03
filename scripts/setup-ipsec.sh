#!/bin/bash
# setup-ipsec.sh — Configure and start strongSwan IPsec tunnels inside network namespaces
# Run as root: sudo bash scripts/setup-ipsec.sh

set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VPN_PSK="${VPN_ANALYZER_PSK:-strongswan-demo-psk-super-secret}"

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (use sudo)"
  exit 1
fi

MODE="tunnel"
IKE_PROPOSAL="aes128-sha256-modp3072"
ESP_PROPOSAL="aes128gcm16"
PROTOCOL="esp"
IPV6=0

while [[ $# -gt 0 ]]; do
  case $1 in
    --mode) MODE="$2"; shift 2 ;;
    --ike) IKE_PROPOSAL="$2"; shift 2 ;;
    --esp) ESP_PROPOSAL="$2"; shift 2 ;;
    --protocol) PROTOCOL="$2"; shift 2 ;;
    --ipv6) IPV6=1; shift ;;
    *) echo "Unknown parameter $1"; exit 1 ;;
  esac
done

if [ "$IPV6" -eq 1 ]; then
  IP_LEFT="fd00::1"
  IP_RIGHT="fd00::2"
  TS_LEFT="fd00::1/128"
  TS_RIGHT="fd00::2/128"
  OVERLAY_SUBNET="fd00::/126" # 126 is equivalent to /30
else
  IP_LEFT="10.0.0.1"
  IP_RIGHT="10.0.0.2"
  TS_LEFT="10.0.0.1/32"
  TS_RIGHT="10.0.0.2/32"
  OVERLAY_SUBNET="10.0.0.0/30"
fi

if [ "$MODE" == "transport" ]; then
  SWANCTL_MODE="transport"
else
  SWANCTL_MODE="tunnel"
fi

echo "[+] Creating per-namespace strongSwan configurations..."
echo "    Mode: $SWANCTL_MODE | IKE: $IKE_PROPOSAL | ESP: $ESP_PROPOSAL | IPv6: $IPV6"

# Create the namespace-specific /etc overlay directories for swanctl
mkdir -p /etc/netns/vpn-left/swanctl
mkdir -p /etc/netns/vpn-right/swanctl

# Core strongSwan config for vpn-left (Unique VICI socket)
cat << CFG > /etc/netns/vpn-left/strongswan.conf
charon {
    pid_file = /run/charon-left.pid
    plugins {
        vici {
            socket = unix:///run/charon-left.vici
        }
    }
}
CFG

# Core strongSwan config for vpn-right (Unique VICI socket)
cat << CFG > /etc/netns/vpn-right/strongswan.conf
charon {
    pid_file = /run/charon-right.pid
    plugins {
        vici {
            socket = unix:///run/charon-right.vici
        }
    }
}
CFG

umask 077
cat << CFG > /etc/netns/vpn-left/swanctl/swanctl.conf
connections {
    host2host {
        local_addrs  = $IP_LEFT
        remote_addrs = $IP_RIGHT
        version = 2
        proposals = $IKE_PROPOSAL

        local {
            auth = psk
            id = vpn-left
        }
        remote {
            auth = psk
            id = vpn-right
        }

        children {
            host2host {
                local_ts  = $TS_LEFT
                remote_ts = $TS_RIGHT
                ${PROTOCOL}_proposals = $ESP_PROPOSAL
                mode = $SWANCTL_MODE
            }
        }
    }
}
secrets {
    ike-1 {
        id-1 = vpn-left
        id-2 = vpn-right
        secret = "$VPN_PSK"
    }
}
CFG

cat << CFG > /etc/netns/vpn-right/swanctl/swanctl.conf
connections {
    host2host {
        local_addrs  = $IP_RIGHT
        remote_addrs = $IP_LEFT
        version = 2
        proposals = $IKE_PROPOSAL

        local {
            auth = psk
            id = vpn-right
        }
        remote {
            auth = psk
            id = vpn-left
        }

        children {
            host2host {
                local_ts  = $TS_RIGHT
                remote_ts = $TS_LEFT
                ${PROTOCOL}_proposals = $ESP_PROPOSAL
                mode = $SWANCTL_MODE
            }
        }
    }
}
secrets {
    ike-1 {
        id-1 = vpn-right
        id-2 = vpn-left
        secret = "$VPN_PSK"
    }
}
CFG

echo "[+] Killing any existing charon processes in namespaces..."
ip netns exec vpn-left pkill charon || true
ip netns exec vpn-right pkill charon || true
rm -f /var/run/charon.pid /run/charon.pid
sleep 1

echo "[+] Starting strongSwan (charon) daemons in namespaces..."
ip netns exec vpn-left /usr/lib/strongswan/charon --use-syslog &

echo "[+] Waiting for vpn-left charon to initialize..."
sleep 2
rm -f /var/run/charon.pid /run/charon.pid

ip netns exec vpn-right /usr/lib/strongswan/charon --use-syslog &

echo "[+] Waiting for daemons to initialize..."
sleep 2

echo "[+] Loading configurations via swanctl..."
ip netns exec vpn-right swanctl --uri unix:///run/charon-right.vici --load-all
ip netns exec vpn-left swanctl --uri unix:///run/charon-left.vici --load-all

echo "[+] Initiating IKEv2 tunnel from vpn-left..."
ip netns exec vpn-left swanctl --uri unix:///run/charon-left.vici --initiate --child host2host

for ns in vpn-left vpn-right; do
    for dir in in out fwd; do
        ip netns exec "$ns" ip xfrm policy del src $OVERLAY_SUBNET dst $OVERLAY_SUBNET dir "$dir" 2>/dev/null \
            && echo "[i] $ns: removed $OVERLAY_SUBNET '$dir' overlay policy"
    done
done

echo "[+] IPsec Setup Complete!"
echo "    Verify with: sudo ip netns exec vpn-left swanctl --uri unix:///run/charon-left.vici --list-sas"
