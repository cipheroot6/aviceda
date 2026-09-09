#!/usr/bin/env python3
import socket
import sys
from pathlib import Path
import importlib.util

def main():
    print("[+] Building malicious IKEv1 Aggressive Mode payload (DES/MD5)...")
    
    # Load the packet building logic from gen-testdata-pcaps.py
    script_dir = Path(__file__).parent
    spec = importlib.util.spec_from_file_location("gen_testdata", script_dir / "gen-testdata-pcaps.py")
    gen_testdata = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_testdata)
    
    # Reconstruct the exact IKE payload from build_s2
    ispi = bytes.fromhex("0102030405060708")
    rspi = bytes.fromhex("1112131415161718")
    transform = gen_testdata.v1_transform(1, 1, [(1, 2), (2, 1), (4, 2), (11, 64)])
    proposal = gen_testdata.v1_proposal(1, 1, [transform])
    sa = gen_testdata.v1_sa_payload(4, [proposal])
    ke = gen_testdata.v1_generic_payload(10, bytes(16))
    nonce = gen_testdata.v1_generic_payload(5, b"\xBB" * 16)
    ident = gen_testdata.v1_generic_payload(8, bytes([1, 0, 0, 0]) + bytes([10, 0, 0, 1]))
    hash_payload = gen_testdata.v1_generic_payload(0, b"\xCC" * 16)
    body = sa + ke + nonce + ident + hash_payload

    req = gen_testdata.ike_header(
        ispi, bytes(8), 1, 
        gen_testdata.IKEV1, 
        gen_testdata.EXCH_V1_AGGRESSIVE, 
        gen_testdata.FLAG_INITIATOR, 
        0, body
    )

    # Wrap it in Ethernet -> IPv4 -> UDP to inject at Layer 2
    req_frame = gen_testdata.eth(
        gen_testdata.MAC_L, 
        gen_testdata.MAC_R, 
        gen_testdata.ipv4(
            gen_testdata.IP_L, 
            gen_testdata.IP_R, 
            17, # UDP protocol
            gen_testdata.udp(500, 500, req), 
            ident=0x1001
        )
    )

    resp = gen_testdata.ike_header(
        ispi, rspi, 1, 
        gen_testdata.IKEV1, 
        gen_testdata.EXCH_V1_AGGRESSIVE, 
        gen_testdata.FLAG_RESPONDER, 
        0, body
    )

    resp_frame = gen_testdata.eth(
        gen_testdata.MAC_R, 
        gen_testdata.MAC_L, 
        gen_testdata.ipv4(
            gen_testdata.IP_R, 
            gen_testdata.IP_L, 
            17, # UDP protocol
            gen_testdata.udp(500, 500, resp), 
            ident=0x1101
        )
    )

    # To complete the session in the live parser, we MUST send a Quick Mode packet (EXCH_V1_QUICK = 32)
    EXCH_V1_QUICK = 32
    quick_req = gen_testdata.ike_header(
        ispi, rspi, 0, 
        gen_testdata.IKEV1, 
        EXCH_V1_QUICK, 
        gen_testdata.FLAG_INITIATOR, 
        1, bytes(16)
    )
    quick_frame = gen_testdata.eth(
        gen_testdata.MAC_L, 
        gen_testdata.MAC_R, 
        gen_testdata.ipv4(
            gen_testdata.IP_L, 
            gen_testdata.IP_R, 
            17, 
            gen_testdata.udp(500, 500, quick_req), 
            ident=0x1002
        )
    )

    # We inject directly into br-vpn (host namespace) where the analyzer is listening
    interface = "br-vpn"
    print(f"[+] Injecting raw Ethernet frames into {interface}...")
    
    try:
        import time
        # socket.ntohs(0x0003) = ETH_P_ALL
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((interface, 0))
        sock.send(req_frame)
        time.sleep(0.1) # Simulate slight network delay
        sock.send(resp_frame)
        time.sleep(0.1)
        sock.send(quick_frame)
        print("[+] Attack sent! Check the dashboard.")
    except PermissionError:
        print(f"[-] Error: You must run this script as root to use raw sockets on {interface}.")
    except OSError as e:
        print(f"[-] Error binding to {interface}: {e}")
        print("[-] Are you sure the interface exists? Try running: sudo bash scripts/setup-netns.sh")

if __name__ == "__main__":
    main()
