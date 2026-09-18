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

echo "[+] Creating per-namespace strongSwan configurations..."

# Create the namespace-specific /etc overlay directories for swanctl
mkdir -p /etc/netns/vpn-left/swanctl
mkdir -p /etc/netns/vpn-right/swanctl

# -----------------------------------------------------------------------------
# Core strongSwan config for vpn-left (Unique VICI socket)
# -----------------------------------------------------------------------------
cat << 'EOF' > /etc/netns/vpn-left/strongswan.conf
charon {
    pid_file = /run/charon-left.pid
    plugins {
        vici {
            socket = unix:///run/charon-left.vici
        }
    }
}
EOF

# -----------------------------------------------------------------------------
# Core strongSwan config for vpn-right (Unique VICI socket)
# -----------------------------------------------------------------------------
cat << 'EOF' > /etc/netns/vpn-right/strongswan.conf
charon {
    pid_file = /run/charon-right.pid
    plugins {
        vici {
            socket = unix:///run/charon-right.vici
        }
    }
}
EOF

# -----------------------------------------------------------------------------
# Configuration for vpn-left (Initiator - 10.0.0.1)
# -----------------------------------------------------------------------------
# Restrict permissions on config files containing secrets
umask 077
cat << EOF > /etc/netns/vpn-left/swanctl/swanctl.conf
connections {
    host2host {
        local_addrs  = 10.0.0.1
        remote_addrs = 10.0.0.2
        version = 2
        proposals = aes128-sha256-modp3072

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
                local_ts  = 10.0.0.1/32
                remote_ts = 10.0.0.2/32
                esp_proposals = aes128gcm16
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
EOF

# -----------------------------------------------------------------------------
# Configuration for vpn-right (Responder - 10.0.0.2)
# -----------------------------------------------------------------------------
cat << EOF > /etc/netns/vpn-right/swanctl/swanctl.conf
connections {
    host2host {
        local_addrs  = 10.0.0.2
        remote_addrs = 10.0.0.1
        version = 2
        proposals = aes128-sha256-modp3072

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
                local_ts  = 10.0.0.2/32
                remote_ts = 10.0.0.1/32
                esp_proposals = aes128gcm16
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
EOF

echo "[+] Killing any existing charon processes in namespaces..."
ip netns exec vpn-left pkill charon || true
ip netns exec vpn-right pkill charon || true
rm -f /var/run/charon.pid /run/charon.pid
sleep 1

echo "[+] Starting strongSwan (charon) daemons in namespaces..."
ip netns exec vpn-left /usr/lib/strongswan/charon --use-syslog &

echo "[+] Waiting for vpn-left charon to initialize..."
sleep 2
# Charon has a hardcoded PID file path (/var/run/charon.pid). 
# Since namespaces share /var/run, we must remove it before starting the second daemon.
rm -f /var/run/charon.pid /run/charon.pid

ip netns exec vpn-right /usr/lib/strongswan/charon --use-syslog &

echo "[+] Waiting for daemons to initialize..."
sleep 2

echo "[+] Loading configurations via swanctl..."
ip netns exec vpn-right swanctl --uri unix:///run/charon-right.vici --load-all
ip netns exec vpn-left swanctl --uri unix:///run/charon-left.vici --load-all

echo "[+] Initiating IKEv2 tunnel from vpn-left..."
ip netns exec vpn-left swanctl --uri unix:///run/charon-left.vici --initiate --child host2host

# -----------------------------------------------------------------------------
# Workaround for host-to-host same-subnet demos: strongSwan's kernel-netlink
# plugin additionally installs broad `src 10.0.0.0/30 dst 10.0.0.0/30 dir
# in|out|fwd` "allow" policies (no template). When the traffic selectors match
# the directly-connected /30 subnet those overlay policies take precedence over
# the /32 ESP template policies, so outbound traffic bypasses IPsec and crosses
# the bridge as PLAINTEXT (ESP SAs stay at 0 bytes). Remove the overlays on both
# netns so the /32 ESP policies actually encrypt. Verified: after removal the
# outbound ESP SA oseq/pkts increment and bidirectional ping is fully encrypted.
# (Re-applied on the next setup; a mid-run CREATE_CHILD_SA rekey may re-add them,
# which is acceptable for the lab since the data plane uses the existing SAs.)
# -----------------------------------------------------------------------------
for ns in vpn-left vpn-right; do
    for dir in in out fwd; do
        ip netns exec "$ns" ip xfrm policy del src 10.0.0.0/30 dst 10.0.0.0/30 dir "$dir" 2>/dev/null \
            && echo "[i] $ns: removed /30 '$dir' overlay policy"
    done
done

echo "[+] IPsec Setup Complete!"
echo "    Verify with: sudo ip netns exec vpn-left swanctl --uri unix:///run/charon-left.vici --list-sas"
