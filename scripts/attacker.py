#!/usr/bin/env python3
import socket
import sys
import time
from pathlib import Path
import importlib.util
import os

os.chdir(Path(__file__).resolve().parent.parent)

def load_generator():
    script_dir = Path(__file__).parent
    spec = importlib.util.spec_from_file_location("gen_testdata", script_dir / "gen-testdata-pcaps.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    return gen

def send_frame(sock, interface, frame):
    try:
        sock.send(frame)
    except Exception as e:
        print(f"[-] Send failed: {e}")

def attack_1_ikev1_aggressive(gen, sock, interface):
    print("[*] Attack 1: IKEv1 Aggressive Mode (DES/MD5) -> Hits R01-R05, R09-R11")
    ispi = bytes.fromhex("0102030405060708")
    rspi = bytes.fromhex("1112131415161718")
    # 1=DES, 2=MD5, 4=DH2, 11=Auth Method(PSK)
    transform = gen.v1_transform(1, 1, [(1, 2), (2, 1), (4, 2), (11, 64)])
    proposal = gen.v1_proposal(1, 1, [transform])
    sa = gen.v1_sa_payload(4, [proposal])
    ke = gen.v1_generic_payload(10, bytes(16))
    nonce = gen.v1_generic_payload(5, b"\xBB" * 16)
    
    # Vendor ID + ID Payload (leaks metadata)
    ident = gen.v1_generic_payload(13, bytes([1, 0, 0, 0]) + b"admin@corp.local")
    vid = gen.v1_generic_payload(0, b"Cisco-IOS-12.4")
    
    body = sa + ke + nonce + ident + vid
    req = gen.ike_header(ispi, bytes(8), 1, gen.IKEV1, gen.EXCH_V1_AGGRESSIVE, gen.FLAG_INITIATOR, 0, body)
    
    frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.50", 17, gen.udp(500, 500, req), 0x1001))
    send_frame(sock, interface, frame)

def attack_2_ikev2_null_encryption(gen, sock, interface):
    print("[*] Attack 2: IKEv2 NULL Encryption -> Hits R06")
    ispi = bytes.fromhex("0202020405060708")
    # 11=ENCR_NULL, 2=PRF_HMAC_SHA1, 2=AUTH_HMAC_SHA1_96, 2=DH2
    t1 = gen.v2_transform(1, 11)  # ENCR_NULL
    t2 = gen.v2_transform(2, 2)   # PRF
    t3 = gen.v2_transform(3, 2)   # INTEG
    t4 = gen.v2_transform(4, 2)   # DH
    proposal = gen.v2_proposal(1, 1, [t1, t2, t3, t4])
    sa = gen.v2_sa_payload(34, [proposal]) # next is KE
    ke = gen.v2_ke_payload(40, 2, bytes(64)) # next is nonce
    nonce = gen.v2_nonce_payload(b"\xAA" * 16)
    
    body = sa + ke + nonce
    req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, gen.EXCH_V2_SA_INIT, gen.FLAG_INITIATOR, 0, body)
    frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.51", 17, gen.udp(500, 500, req), 0x2001))
    send_frame(sock, interface, frame)

def attack_3_ikev2_retransmit_flood(gen, sock, interface):
    print("[*] Attack 3: IKEv2 Retransmission Flood -> Hits R12, Model A Anomaly")
    ispi = bytes.fromhex("0303030405060708")
    # Normal AES-GCM proposal
    t1 = gen.v2_transform(1, 20, 256)
    t2 = gen.v2_transform(2, 5)
    t3 = gen.v2_transform(4, 19)
    proposal = gen.v2_proposal(1, 1, [t1, t2, t3])
    sa = gen.v2_sa_payload(34, [proposal])
    ke = gen.v2_ke_payload(40, 19, bytes(32))
    nonce = gen.v2_nonce_payload(b"\xCC" * 16)
    
    body = sa + ke + nonce
    req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, gen.EXCH_V2_SA_INIT, gen.FLAG_INITIATOR, 0, body)
    
    # Send 15 identical packets with increasing slight delay to simulate a flood/DDoS
    for i in range(15):
        frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.52", 17, gen.udp(500, 500, req), 0x3000 + i))
        send_frame(sock, interface, frame)
        time.sleep(0.01)

def attack_4_weak_dh_sha1(gen, sock, interface):
    print("[*] Attack 4: IKEv2 Weak DH (Group 5) & SHA1 -> Hits R07, R08")
    ispi = bytes.fromhex("0404040405060708")
    t1 = gen.v2_transform(1, 12, 128) # AES-CBC
    t2 = gen.v2_transform(2, 2)       # PRF-SHA1
    t3 = gen.v2_transform(3, 2)       # AUTH-SHA1
    t4 = gen.v2_transform(4, 5)       # DH Group 5 (1536-bit)
    proposal = gen.v2_proposal(1, 1, [t1, t2, t3, t4])
    sa = gen.v2_sa_payload(34, [proposal])
    ke = gen.v2_ke_payload(40, 5, bytes(192))
    nonce = gen.v2_nonce_payload(b"\xDD" * 16)
    
    body = sa + ke + nonce
    req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, gen.EXCH_V2_SA_INIT, gen.FLAG_INITIATOR, 0, body)
    frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.53", 17, gen.udp(500, 500, req), 0x4001))
    send_frame(sock, interface, frame)

def attack_5_massive_storm(gen, sock, interface):
    print("[*] Attack 5: Massive Distributed Scan (Populating Live Feed with 30+ sessions)...")
    import random
    
    for i in range(30):
        # Generate random SPI and IP for each to force the backend to track them as unique sessions
        ispi = bytes([random.randint(1, 255) for _ in range(8)])
        src_ip = f"10.0.0.{random.randint(100, 200)}"
        
        # Mix of Safe and Malicious
        is_malicious = random.choice([True, False, True]) # 66% chance malicious
        
        if is_malicious:
            # Send IKEv1 Aggressive (DES)
            t = gen.v1_transform(1, 1, [(1, 2)])
            prop = gen.v1_proposal(1, 1, [t])
            sa = gen.v1_sa_payload(4, [prop])
            ke = gen.v1_generic_payload(10, bytes(16))
            nonce = gen.v1_generic_payload(0, b"\xAA" * 16)
            body = sa + ke + nonce
            req = gen.ike_header(ispi, bytes(8), 1, gen.IKEV1, gen.EXCH_V1_AGGRESSIVE, gen.FLAG_INITIATOR, 0, body)
            frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 17, gen.udp(500, 500, req), 0x5000 + i))
        else:
            # Send Safe IKEv2 (AES-GCM)
            t = gen.v2_transform(1, 20, 256)
            prop = gen.v2_proposal(1, 1, [t])
            sa = gen.v2_sa_payload(34, [prop])
            ke = gen.v2_ke_payload(40, 19, bytes(32))
            nonce = gen.v2_nonce_payload(b"\xBB" * 16)
            body = sa + ke + nonce
            req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, gen.EXCH_V2_SA_INIT, gen.FLAG_INITIATOR, 0, body)
            frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 17, gen.udp(500, 500, req), 0x5000 + i))
            
        send_frame(sock, interface, frame)
        time.sleep(0.05) # Blast them fast!

def main():
    print("[===================================================]")
    print("[!] FULL-SPECTRUM VPN THREAT SIMULATOR INITIATED     ]")
    print("[===================================================]")
    
    gen = load_generator()
    interface = "br-vpn"
    
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((interface, 0))
        
        # Fire the precise targeted attacks first
        attack_1_ikev1_aggressive(gen, sock, interface)
        time.sleep(0.5)
        attack_2_ikev2_null_encryption(gen, sock, interface)
        time.sleep(0.5)
        attack_3_ikev2_retransmit_flood(gen, sock, interface)
        time.sleep(0.5)
        attack_4_weak_dh_sha1(gen, sock, interface)
        time.sleep(0.5)
        
        # Fire the massive storm to populate the Live Risk Velocity chart
        attack_5_massive_storm(gen, sock, interface)
        
        print("\n[+] All attack vectors deployed successfully.")
        print("[+] Return to the VPN Analyzer Dashboard to review the massive alert spike.")
        
    except PermissionError:
        print(f"[-] ERROR: Root privileges required for raw packet injection on {interface}.")
    except OSError as e:
        print(f"[-] ERROR binding to {interface}: {e}")
        print("[-] Did you run 'sudo bash scripts/setup-netns.sh'?")

if __name__ == "__main__":
    main()
