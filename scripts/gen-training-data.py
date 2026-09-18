#!/usr/bin/env python3
import sys
import os
from pathlib import Path
os.chdir(Path(__file__).resolve().parent.parent)
import random
import csv
import copy

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from backend.ml.features_a import extract_ike_features

def gen_benign():
    return {
        "ike_version": 2,
        "exchange_type": 34, # IKE_SA_INIT
        "proposals": [{
            "transforms": [
                {"type": "ENCR", "id": random.choice([20, 18, 12]), "keylen": random.choice([256, 128])}, # GCM, CCM, CBC
                {"type": "INTEG", "id": random.choice([12, 14])}, # SHA256/512
                {"type": "PRF", "id": random.choice([5, 6, 7])}, # HMAC-SHA2-256/384/512
                {"type": "DH", "id": random.choice([14, 19, 20, 21])}
            ]
        }],
        "auth_method": random.choice(["PSK", "RSA_SIG", "ECDSA-256"]),
        "pfs_enabled": True,
        "aggressive_mode": False,
        "nat_traversal": random.choice([True, False]),
        "fragmentation": random.choice([True, False]),
        "retransmit_count": random.randint(0, 2),
        "packet_deltas_ms": [random.uniform(10, 50) for _ in range(4)],
        "sa_lifetime_seconds": random.choice([3600, 28800, 86400]),
        "has_identity": True,
        "vpn_mode": "TUNNEL",
        "ip_version": random.choice([4, 6]),
        "vendor_ids": ["strongSwan"] if random.random() > 0.5 else [],
        "notify_payloads": ["NAT_DETECTION"] * random.randint(0, 2)
    }

def gen_suspicious():
    return {
        "ike_version": random.choice([1, 2]),
        "exchange_type": random.choice([2, 34]), # Main Mode or IKE_SA_INIT
        "proposals": [{
            "transforms": [
                {"type": "ENCR", "id": 12, "keylen": 128}, # CBC
                {"type": "INTEG", "id": 2}, # SHA1
                {"type": "PRF", "id": 2}, # HMAC-SHA1
                {"type": "DH", "id": 5} # DH-5 (1536)
            ]
        }, {
            "transforms": [
                {"type": "ENCR", "id": 2, "keylen": 0}, # DES proposed as alternative
                {"type": "INTEG", "id": 1},
                {"type": "DH", "id": 2}
            ]
        }],
        "auth_method": "PSK",
        "pfs_enabled": False,
        "aggressive_mode": False,
        "nat_traversal": random.choice([True, False]),
        "fragmentation": False,
        "retransmit_count": random.randint(0, 4),
        "packet_deltas_ms": [random.uniform(50, 200) for _ in range(4)],
        "sa_lifetime_seconds": random.choice([3600, 28800, 86400, 172800]), 
        "has_identity": True,
        "vpn_mode": random.choice(["TUNNEL", "TRANSPORT"]),
        "ip_version": random.choice([4, 6]),
        "vendor_ids": ["cisco-vpn-client"] if random.random() > 0.5 else ["strongSwan"],
        "notify_payloads": ["NAT_DETECTION"] * random.randint(0, 2)
    }

def gen_malicious():
    return {
        "ike_version": 1,
        "exchange_type": 4, # Aggressive Mode
        "proposals": [{
            "transforms": [
                {"type": "ENCR", "id": random.choice([2, 3, 11]), "keylen": 0}, # DES, 3DES, NULL
                {"type": "INTEG", "id": 1}, # MD5
                {"type": "PRF", "id": 1}, # HMAC-MD5
                {"type": "DH", "id": random.choice([1, 2])} # DH-1/2
            ]
        }],
        "auth_method": "PSK",
        "pfs_enabled": False,
        "aggressive_mode": True,
        "nat_traversal": False,
        "fragmentation": random.choice([True, False]),
        "retransmit_count": random.randint(5, 10), # Flood
        "packet_deltas_ms": [random.uniform(0.1, 5) for _ in range(4)], # Fast
        "sa_lifetime_seconds": random.choice([0, 3600, 28800, 86400]),
        "has_identity": True,
        "vpn_mode": "TUNNEL",
        "ip_version": random.choice([4, 6]),
        "vendor_ids": ["vpn-cracker"] if random.random() > 0.5 else ["strongSwan"],
        "notify_payloads": ["INITIAL_CONTACT"]
    }

def main():
    os.makedirs("dataset/ike_anomaly", exist_ok=True)
    
    samples = []
    # 700 benign (Label 0)
    for _ in range(700):
        samples.append((extract_ike_features(gen_benign()), 0))
    # 250 suspicious (Label 1)
    for _ in range(250):
        samples.append((extract_ike_features(gen_suspicious()), 1))
    # 250 malicious (Label 2)
    for _ in range(250):
        samples.append((extract_ike_features(gen_malicious()), 2))
        
    random.shuffle(samples)
    
    split_idx = int(len(samples) * 0.8)
    train_data = samples[:split_idx]
    test_data = samples[split_idx:]
    
    def write_csv(filename, data):
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            header = [f"f_{i}" for i in range(28)] + ["label"]
            writer.writerow(header)
            for row in data:
                writer.writerow(row[0] + [row[1]])
                
    write_csv("dataset/ike_anomaly/ike_train.csv", train_data)
    write_csv("dataset/ike_anomaly/ike_test.csv", test_data)
    print(f"Generated {len(train_data)} train and {len(test_data)} test samples.")

if __name__ == "__main__":
    main()
