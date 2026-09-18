#!/usr/bin/env python3
"""
Generate synthetic dataset for Model C (Cipher Suite Inferrer).
Simulates ESP packet sizes based on known cryptographic padding and overheads.
"""

import os
from pathlib import Path
os.chdir(Path(__file__).resolve().parent.parent)
import csv
import random
import numpy as np
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from backend.ml.features_c import extract_cipher_features

# Label Mapping
# 0: AES-GCM, 1: AES-CBC, 2: ChaCha20-Poly1305, 3: 3DES-CBC
MODES = {
    "AES-GCM": 0,
    "AES-CBC": 1,
    "ChaCha20-Poly1305": 2,
    "3DES-CBC": 3
}

def generate_base_payloads(n_packets):
    # Network traffic is typically bimodal: many small packets (ACKs, small requests), some MTU-sized packets
    sizes = []
    for _ in range(n_packets):
        if random.random() < 0.4:
            sizes.append(random.randint(40, 100)) # Small packets
        else:
            sizes.append(random.randint(500, 1400)) # Large packets
    return sizes

def apply_esp_overhead(payloads, mode):
    esp_sizes = []
    for p in payloads:
        if mode == "AES-GCM":
            # ESP Header (8) + IV (8) + Payload + Pad Length (1) + Next Header (1)
            # Padding to 4-byte boundary
            base_len = p + 2
            pad = (4 - (base_len % 4)) % 4
            total = 8 + 8 + base_len + pad + 16 # 16 byte ICV
            esp_sizes.append(total)
            
        elif mode == "AES-CBC":
            # ESP Header (8) + IV (16) + Payload + Pad Length (1) + Next Header (1)
            # Padding to 16-byte boundary
            base_len = p + 2
            pad = (16 - (base_len % 16)) % 16
            # Assuming HMAC-SHA256 (16 bytes truncated or full 32? Let's say 16 bytes for IPsec standard truncation)
            total = 8 + 16 + base_len + pad + 16
            esp_sizes.append(total)
            
        elif mode == "ChaCha20-Poly1305":
            # ESP Header (8) + IV (8) + Payload + Pad Length (1) + Next Header (1)
            # Padding to 4-byte boundary
            base_len = p + 2
            pad = (4 - (base_len % 4)) % 4
            total = 8 + 8 + base_len + pad + 16
            esp_sizes.append(total)
            
        elif mode == "3DES-CBC":
            # ESP Header (8) + IV (8) + Payload + Pad Length (1) + Next Header (1)
            # Padding to 8-byte boundary
            base_len = p + 2
            pad = (8 - (base_len % 8)) % 8
            # Assuming HMAC-SHA1 (12 bytes truncated)
            total = 8 + 8 + base_len + pad + 12
            esp_sizes.append(total)
            
    return esp_sizes

def main():
    out_dir = "dataset/cipher_inference"
    os.makedirs(out_dir, exist_ok=True)
    
    samples = []
    
    # Generate 5000 flows
    for _ in range(5000):
        mode_name = random.choice(list(MODES.keys()))
        label = MODES[mode_name]
        
        n_packets = random.randint(50, 500)
        base_payloads = generate_base_payloads(n_packets)
        esp_sizes = apply_esp_overhead(base_payloads, mode_name)
        
        flow_dict = {"pkt_sizes": esp_sizes}
        features = extract_cipher_features(flow_dict)
        samples.append((features, label))
        
    random.shuffle(samples)
    split_idx = int(len(samples) * 0.8)
    train_data = samples[:split_idx]
    test_data = samples[split_idx:]
    
    def write_csv(filename, data):
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            header = [f"f_{i}" for i in range(10)] + ["label"]
            writer.writerow(header)
            for row in data:
                writer.writerow(row[0] + [row[1]])
                
    write_csv(f"{out_dir}/cipher_train.csv", train_data)
    write_csv(f"{out_dir}/cipher_test.csv", test_data)
    
    print(f"Generated {len(train_data)} train and {len(test_data)} test samples for Model C in {out_dir}")

if __name__ == "__main__":
    main()
