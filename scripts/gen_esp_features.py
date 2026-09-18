#!/usr/bin/env python3
"""gen_esp_features.py — Extract ESP flow features from raw PCAPs for Model B."""
import sys
import os
from pathlib import Path
os.chdir(Path(__file__).resolve().parent.parent)
import glob
import csv
import random

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from backend.ml.features_b import extract_esp_features

# Ensure we can import vpn_parser if compiled
try:
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../vpn_parser')))
    import vpn_parser
except ImportError:
    print("ERROR: vpn_parser module not found. Make sure you run `maturin develop` inside vpn_parser.")
    sys.exit(1)

# 6 Classes
LABEL_MAP = {
    "voip": 0,
    "video": 1,
    "web": 2,
    "email": 3,
    "icmp": 4,
    "chat": 5
}

def flow_to_dict(flow) -> dict:
    """Convert Rust ESPFlow object to dictionary for feature extractor."""
    try:
        # If to_dict is implemented
        return flow.to_dict()
    except AttributeError:
        # Fallback to direct attribute access
        return {
            "flow_id": getattr(flow, "flow_id", ""),
            "pkt_count": getattr(flow, "pkt_count", 0),
            "byte_count": getattr(flow, "byte_count", 0),
            "duration_s": getattr(flow, "duration_s", 0.0),
            "pkt_sizes": getattr(flow, "pkt_sizes", []),
            "inter_arrival_ms": getattr(flow, "inter_arrival_ms", []),
            "outbound_pkts": getattr(flow, "outbound_pkts", 0),
            "inbound_pkts": getattr(flow, "inbound_pkts", 0),
        }

def main():
    pcap_dir = "dataset/esp_traffic/raw_pcaps"
    out_dir = "dataset/esp_traffic"
    os.makedirs(out_dir, exist_ok=True)
    
    pcap_files = glob.glob(f"{pcap_dir}/*.pcap")
    if not pcap_files:
        print(f"No PCAP files found in {pcap_dir}. Run capture-dataset.sh first.")
        return
        
    samples = []
    
    print(f"Processing {len(pcap_files)} PCAP files...")
    for pcap_path in pcap_files:
        filename = os.path.basename(pcap_path)
        
        # Determine class from prefix (e.g. voip_1.pcap -> voip)
        class_name = filename.split('_')[0]
        if class_name not in LABEL_MAP:
            print(f"Skipping {filename}: Unknown class prefix.")
            continue
            
        label = LABEL_MAP[class_name]
        
        try:
            # Parse PCAP using the Rust extension
            sessions, flows = vpn_parser.parse_pcap(pcap_path)
            
            # Use the largest flow in the pcap as the primary connection
            if flows:
                primary_flow = max(flows, key=lambda f: getattr(f, "pkt_count", 0))
                flow_dict = flow_to_dict(primary_flow)
                features = extract_esp_features(flow_dict)
                samples.append((features, label))
        except Exception as e:
            print(f"Error parsing {filename}: {e}")

    if not samples:
        print("No samples extracted.")
        return
        
    random.shuffle(samples)
    split_idx = int(len(samples) * 0.8)
    train_data = samples[:split_idx]
    test_data = samples[split_idx:]
    
    def write_csv(filename, data):
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            header = [f"f_{i}" for i in range(16)] + ["label"]
            writer.writerow(header)
            for row in data:
                writer.writerow(row[0] + [row[1]])
                
    write_csv(f"{out_dir}/esp_train.csv", train_data)
    write_csv(f"{out_dir}/esp_test.csv", test_data)
    
    print(f"Generated {len(train_data)} train and {len(test_data)} test samples for Model B.")

if __name__ == "__main__":
    main()
