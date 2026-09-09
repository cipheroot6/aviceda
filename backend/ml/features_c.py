
from logger import setup_logger
logger = setup_logger(__name__)

import numpy as np
from typing import Any

def extract_cipher_features(flow: dict[str, Any]) -> list[float]:
    """Extract 10-dimensional feature vector for Cipher Suite inference (Model C).
    
    1. pkt_size_mod_8 (ratio of packets aligned to 8 bytes)
    2. pkt_size_mod_16 (ratio aligned to 16 bytes)
    3. pkt_size_mod_32
    4. pkt_size_mod_64
    5. pkt_size_std (normalized standard deviation)
    6. icv_len_estimate (heuristic ICV length indicator)
    7. size_quantization (measure of clustering around block sizes)
    8. avg_pkt_size (normalized average)
    9. size_entropy (distribution entropy of sizes)
    10. large_pkt_ratio (ratio of packets > 1200 bytes)
    """
    sizes = flow.get("pkt_sizes", [])
    if not sizes:
        return [0.0] * 10
        
    arr = np.asarray(sizes, dtype=np.float32)
    n = len(arr)
    
    # 1-4: Modulo alignments
    mod_8 = float(np.sum(arr % 8 == 0)) / n
    mod_16 = float(np.sum(arr % 16 == 0)) / n
    mod_32 = float(np.sum(arr % 32 == 0)) / n
    mod_64 = float(np.sum(arr % 64 == 0)) / n
    
    # 5: Std deviation
    std = float(np.std(arr)) / 1500.0
    
    # 6: ICV len estimate
    icv_len_estimate = float(np.mean(arr % 16)) / 16.0
    
    # 7: Size quantization
    unique_sizes = len(np.unique(arr))
    size_quantization = float(unique_sizes) / n if n > 0 else 0.0
    
    # 8: Avg size
    avg_size = float(np.mean(arr)) / 1500.0
    
    # 9: Entropy
    hist, _ = np.histogram(arr, bins=20, density=False)
    hist = hist[hist > 0]
    hist = hist / np.sum(hist)  # normalize to probabilities
    entropy = -np.sum(hist * np.log2(hist)) if len(hist) > 0 else 0.0
    
    # 10: Large packet ratio
    large_ratio = float(np.sum(arr > 1200)) / n
    
    return [
        mod_8,
        mod_16,
        mod_32,
        mod_64,
        std,
        icv_len_estimate,
        size_quantization,
        avg_size,
        entropy,
        large_ratio
    ]
