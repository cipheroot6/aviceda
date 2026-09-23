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

def force_emit(gen, sock, interface, ispi, is_v1=False, src_ip="10.0.0.1"):
    # The Rust parser holds sessions in memory until they complete (to avoid spam).
    # Since these are exploits/floods that never complete normally, we send a fake
    # closing exchange (AUTH for v2, QUICK for v1) to force the backend to emit it to the dashboard.
    exchange = 32 if is_v1 else 35
    ver = gen.IKEV1 if is_v1 else gen.IKEV2
    dummy = gen.ike_header(ispi, bytes(8), 0, ver, exchange, gen.FLAG_INITIATOR, 0, bytes(16))
    frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 17, gen.udp(500, 500, dummy), 0xFFFF))
    send_frame(sock, interface, frame)

def attack_1_ikev1_aggressive(gen, sock, interface):
    print("[*] Attack 1: IKEv1 Aggressive Mode with DES/MD5 + Cleartext Vendor ID...")
    ispi = bytes.fromhex("0101010101010101")
    t = gen.v1_transform(1, 1, [(1, 2), (2, 1), (3, 1), (4, 1)])
    prop = gen.v1_proposal(1, 1, [t])
    sa = gen.v1_sa_payload(4, [prop])
    ke = gen.v1_generic_payload(10, bytes(16))
    nonce = gen.v1_generic_payload(5, b"\xBB" * 16)
    ident = gen.v1_generic_payload(13, bytes([1, 0, 0, 0]) + b"admin@corp.local")
    vid = gen.v1_generic_payload(0, b"Cisco-IOS-12.4")
    
    body = sa + ke + nonce + ident + vid
    req = gen.ike_header(ispi, bytes(8), 1, gen.IKEV1, gen.EXCH_V1_AGGRESSIVE, gen.FLAG_INITIATOR, 0, body)
    frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.50", 17, gen.udp(500, 500, req), 0x1000))
    send_frame(sock, interface, frame)
    force_emit(gen, sock, interface, ispi, True, gen.IP_L)

def attack_2_ikev2_null_encryption(gen, sock, interface):
    print("[*] Attack 2: IKEv2 NULL Encryption Downgrade...")
    ispi = bytes.fromhex("0202020405060708")
    t1 = gen.v2_transform(1, 11)  # ENCR_NULL
    t2 = gen.v2_transform(2, 2)
    t3 = gen.v2_transform(3, 2)
    t4 = gen.v2_transform(4, 2)
    proposal = gen.v2_proposal(1, 1, [t1, t2, t3, t4])
    sa = gen.v2_sa_payload(34, [proposal])
    ke = gen.v2_ke_payload(40, 2, bytes(64))
    nonce = gen.v2_nonce_payload(b"\xAA" * 16)
    
    body = sa + ke + nonce
    req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, 34, gen.FLAG_INITIATOR, 0, body)
    frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.51", 17, gen.udp(500, 500, req), 0x2001))
    send_frame(sock, interface, frame)
    force_emit(gen, sock, interface, ispi, False, gen.IP_L)

def attack_3_ikev2_retransmit_flood(gen, sock, interface):
    print("[*] Attack 3: IKEv2 Retransmit Flood (DoS / ML Anomaly)...")
    ispi = bytes.fromhex("0303030405060708")
    t1 = gen.v2_transform(1, 20, 256)
    t2 = gen.v2_transform(2, 5)
    t3 = gen.v2_transform(4, 19)
    proposal = gen.v2_proposal(1, 1, [t1, t2, t3])
    sa = gen.v2_sa_payload(34, [proposal])
    ke = gen.v2_ke_payload(40, 19, bytes(32))
    nonce = gen.v2_nonce_payload(b"\xCC" * 16)
    
    body = sa + ke + nonce
    req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, 34, gen.FLAG_INITIATOR, 0, body)
    
    for i in range(15):
        frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.52", 17, gen.udp(500, 500, req), 0x3000 + i))
        send_frame(sock, interface, frame)
        time.sleep(0.01)
    force_emit(gen, sock, interface, ispi, False, gen.IP_L)

def attack_4_weak_dh_sha1(gen, sock, interface):
    print("[*] Attack 4: IKEv2 Weak DH (Group 5) & SHA1...")
    ispi = bytes.fromhex("0404040405060708")
    t1 = gen.v2_transform(1, 12, 128)
    t2 = gen.v2_transform(2, 2)
    t3 = gen.v2_transform(3, 2)
    t4 = gen.v2_transform(4, 5) # DH Group 5
    proposal = gen.v2_proposal(1, 1, [t1, t2, t3, t4])
    sa = gen.v2_sa_payload(34, [proposal])
    ke = gen.v2_ke_payload(40, 5, bytes(192))
    nonce = gen.v2_nonce_payload(b"\xDD" * 16)
    
    body = sa + ke + nonce
    req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, 34, gen.FLAG_INITIATOR, 0, body)
    frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(gen.IP_L, "10.0.0.53", 17, gen.udp(500, 500, req), 0x4001))
    send_frame(sock, interface, frame)
    force_emit(gen, sock, interface, ispi, False, gen.IP_L)

def attack_random_session(gen, sock, interface, session_count, profile_choice):
    import random
    import time
    import os
    ispi = bytes([random.randint(1, 255) for _ in range(8)])
    src_ip = f"10.0.0.{random.randint(50, 250)}"
    
    # Decide traffic class based on the current run's cluster profile
    if profile_choice == "v1_heavy":
        t_class = random.choices(["critical", "warn", "safe"], weights=[0.8, 0.1, 0.1])[0]
    elif profile_choice == "v2_heavy":
        t_class = random.choices(["critical", "warn", "safe"], weights=[0.1, 0.3, 0.6])[0]
    elif profile_choice == "stealth":
        t_class = random.choices(["critical", "warn", "safe"], weights=[0.05, 0.15, 0.8])[0]
    else:
        t_class = random.choices(["critical", "warn", "safe"], weights=[0.33, 0.33, 0.34])[0]
        
    if t_class == "critical":
        # Send IKEv1 Aggressive (DES)
        t = gen.v1_transform(1, 1, [(1, 2)])
        prop = gen.v1_proposal(1, 1, [t])
        sa = gen.v1_sa_payload(4, [prop])
        ke = gen.v1_generic_payload(10, bytes(16))
        nonce = gen.v1_generic_payload(0, b"\xAA" * 16)
        body = sa + ke + nonce
        req = gen.ike_header(ispi, bytes(8), 1, gen.IKEV1, gen.EXCH_V1_AGGRESSIVE, gen.FLAG_INITIATOR, 0, body)
        frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 17, gen.udp(500, 500, req), 0x5000 + session_count))
        send_frame(sock, interface, frame)
        force_emit(gen, sock, interface, ispi, True, src_ip)
        
    elif t_class == "warn":
        # Send IKEv2 with weak integrity/DH to trigger WARN (R07/R08)
        t_encr = gen.v2_transform(1, 12, 128)  # AES-CBC
        t_integ = gen.v2_transform(3, 2, 0)    # SHA1
        t_prf = gen.v2_transform(2, 2, 0)      # PRF_HMAC_SHA1
        t_dh = gen.v2_transform(4, 5, 0)       # DH Group 5 (1536)
        prop = gen.v2_proposal(1, 1, [t_encr, t_integ, t_prf, t_dh])
        sa = gen.v2_sa_payload(34, [prop])
        ke = gen.v2_ke_payload(5, 19, bytes(192))
        nonce = gen.v2_nonce_payload(b"\xBB" * 16)
        body = sa + ke + nonce
        req = gen.ike_header(ispi, bytes(8), 0, gen.IKEV2, 34, gen.FLAG_INITIATOR, 0, body)
        frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 17, gen.udp(500, 500, req), 0x5000 + session_count))
        send_frame(sock, interface, frame)
        force_emit(gen, sock, interface, ispi, False, src_ip)
        
        import struct
        esp_spi = random.randint(0x1000, 0xFFFF)
        for seq in range(1, 51):
            esp_payload = struct.pack("!II", esp_spi, seq) + os.urandom(random.randint(64, 256))
            esp_frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 50, esp_payload, 0x6000 + seq))
            send_frame(sock, interface, esp_frame)
        
    else:
        # Send Safe IKEv2 (AES-GCM, DH-14)
        t_encr = gen.v2_transform(1, 20, 256)
        t_prf = gen.v2_transform(2, 5, 0)
        t_integ = gen.v2_transform(3, 12, 0)
        t_dh = gen.v2_transform(4, 14, 0)
        
        prop = gen.v2_proposal(1, 1, [t_encr, t_prf, t_integ, t_dh])
        sa = gen.v2_sa_payload(34, [prop])
        ke = gen.v2_ke_payload(40, 14, os.urandom(256))
        nonce = gen.v2_nonce_payload(os.urandom(32))
        
        body = sa + ke + nonce
        req = gen.ike_header(ispi, bytes(8), 33, gen.IKEV2, gen.EXCH_V2_SA_INIT, gen.FLAG_INITIATOR, 0, body)
        frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 17, gen.udp(500, 500, req), 0x5000 + session_count))
        send_frame(sock, interface, frame)
        force_emit(gen, sock, interface, ispi, False, src_ip)
        
        # Send a burst of ESP packets to populate the "Traffic Profile" data
        import struct
        esp_spi = random.randint(0x1000, 0xFFFF)
        for seq in range(1, 51):
            esp_payload = struct.pack("!II", esp_spi, seq) + os.urandom(random.randint(64, 256))
            esp_frame = gen.eth(gen.MAC_L, gen.MAC_R, gen.ipv4(src_ip, "10.0.0.2", 50, esp_payload, 0x6000 + seq))
            send_frame(sock, interface, esp_frame)

def main():
    print("[===================================================]")
    print("[!] FULL-SPECTRUM VPN THREAT SIMULATOR INITIATED     ]")
    print("[===================================================]")
    
    gen = load_generator()
    interface = "br-vpn"
    
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((interface, 0))
        
        import random
        profile_choice = random.choice(["v1_heavy", "v2_heavy", "chaos", "stealth"])
        
        print(f"[*] Starting 40-second organic attack window (Profile: {profile_choice})...")
        start_time = time.time()
        session_count = 0
        
        # To ensure all targeted attacks fire at least once, we queue them
        targeted_queue = [
            attack_1_ikev1_aggressive,
            attack_2_ikev2_null_encryption,
            attack_3_ikev2_retransmit_flood,
            attack_4_weak_dh_sha1
        ]
        random.shuffle(targeted_queue)
        
        last_targeted = 0
        
        while time.time() - start_time < 42:
            session_count += 1
            
            # Fire a targeted attack roughly every 8 seconds if any are left
            if targeted_queue and time.time() - last_targeted > 8:
                attack = targeted_queue.pop(0)
                attack(gen, sock, interface)
                last_targeted = time.time()
                time.sleep(0.5)
                continue
                
            # Otherwise fire a random session
            attack_random_session(gen, sock, interface, session_count, profile_choice)
            
            # Random bursty delays (organic timing)
            if random.random() > 0.8:
                time.sleep(random.uniform(0.1, 0.4))
            else:
                time.sleep(random.uniform(0.01, 0.05))
                
        print("\n[+] All attack vectors deployed successfully.")
        print("[+] Return to the VPN Analyzer Dashboard to review the massive alert spike.")
        
    except PermissionError:
        print(f"[-] ERROR: Root privileges required for raw packet injection on {interface}.")
    except OSError as e:
        print(f"[-] ERROR binding to {interface}: {e}")
        print("[-] Did you run 'sudo bash scripts/setup-netns.sh'?")

if __name__ == "__main__":
    main()
