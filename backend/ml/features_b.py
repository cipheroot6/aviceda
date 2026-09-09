
from logger import setup_logger
logger = setup_logger(__name__)

import numpy as np
import math

def extract_esp_features(flow: dict) -> list[float]:
    """Extracts a 16-dimensional feature vector from an ESPFlow dictionary."""
    
    pkt_sizes = flow.get("pkt_sizes", [])
    if not pkt_sizes:
        pkt_sizes = [0]
        
    avg_pkt_size = np.mean(pkt_sizes)
    std_pkt_size = np.std(pkt_sizes)
    min_pkt_size = np.min(pkt_sizes)
    max_pkt_size = np.max(pkt_sizes)
    
    pkt_count = flow.get("pkt_count", 0)
    byte_count = flow.get("byte_count", 0)
    duration_s = max(flow.get("duration_s", 0.001), 0.001)
    
    pkt_rate_pps = pkt_count / duration_s
    byte_rate_bps = byte_count / duration_s
    
    small_pkt_count = sum(1 for s in pkt_sizes if s < 100)
    large_pkt_count = sum(1 for s in pkt_sizes if s > 1000)
    
    small_pkt_ratio = small_pkt_count / len(pkt_sizes) if pkt_sizes else 0.0
    large_pkt_ratio = large_pkt_count / len(pkt_sizes) if pkt_sizes else 0.0
    
    iats = flow.get("inter_arrival_ms", [])
    if not iats:
        iats = [0.0]
        
    avg_iat = np.mean(iats)
    std_iat = np.std(iats)
    burst_count = sum(1 for iat in iats if iat < 10)
    burst_ratio = burst_count / len(iats) if iats else 0.0
    
    outbound = flow.get("outbound_pkts", 0)
    inbound = flow.get("inbound_pkts", 0)
    total_pkts = max(outbound + inbound, 1)
    
    direction_ratio = outbound / total_pkts
    bidir_ratio = abs(outbound - inbound) / total_pkts
    
    # Periodicity via FFT
    if len(pkt_sizes) > 4:
        fft_vals = np.abs(np.fft.rfft(pkt_sizes))
        if np.sum(fft_vals) > 0:
            # We skip the DC component (index 0)
            periodicity_score = np.max(fft_vals[1:]) / np.sum(fft_vals[1:]) if len(fft_vals) > 1 and np.sum(fft_vals[1:]) > 0 else 0.0
        else:
            periodicity_score = 0.0
    else:
        periodicity_score = 0.0
        
    # Size Entropy
    hist, _ = np.histogram(pkt_sizes, bins=10, density=False)
    hist = hist[hist > 0]
    hist = hist / np.sum(hist) # normalize to probabilities
    size_entropy = -np.sum(hist * np.log2(hist)) if len(hist) > 0 else 0.0
    
    features = [
        avg_pkt_size / 1500.0,                              # 1
        std_pkt_size / 1500.0,                              # 2
        min_pkt_size / 1500.0,                              # 3
        max_pkt_size / 1500.0,                              # 4
        math.log1p(pkt_rate_pps) / 10.0,                    # 5 (log normalized approx)
        math.log1p(byte_rate_bps) / 20.0,                   # 6 (log normalized approx)
        duration_s / 300.0,                                 # 7
        small_pkt_ratio,                                    # 8
        large_pkt_ratio,                                    # 9
        math.log1p(avg_iat) / 10.0,                         # 10
        math.log1p(std_iat) / 10.0,                         # 11
        burst_ratio,                                        # 12
        direction_ratio,                                    # 13
        periodicity_score,                                  # 14
        size_entropy / 4.0, # max entropy for 10 bins is ~3.32 bits # 15
        bidir_ratio                                         # 16
    ]
    return features
