
from logger import setup_logger
logger = setup_logger(__name__)

import numpy as np

def get_transform_severity(t_type: str, t_id: int) -> float:
    if t_type == "ENCR":
        if t_id in [2, 3, 11]: return 1.0  # DES, 3DES, NULL (CRITICAL)
        if t_id in [12]: return 0.0        # AES-CBC
        if t_id in [18, 20]: return 0.0    # AES-CCM, AES-GCM
    if t_type == "INTEG":
        if t_id == 1: return 1.0           # MD5
        if t_id == 2: return 0.45          # SHA1 (MEDIUM)
        if t_id in [12, 14]: return 0.0    # SHA256/512
    if t_type == "DH":
        if t_id in [1, 2]: return 1.0      # 768/1024
        if t_id == 5: return 0.45          # 1536
        if t_id in [14, 19, 20, 21]: return 0.0
    return 0.15 # unknown = low risk penalty

def extract_ike_features(session: dict) -> list[float]:
    """Extracts a 28-dimensional feature vector from an IKESession dictionary."""
    
    proposals = session.get("proposals", [])
    
    # Track the first proposal for baseline transform values if present
    first_encr_id, first_keylen, first_integ_id, first_prf_id, first_dh_id = 0, 0, 0, 0, 0
    num_transforms = 0
    min_proposal_score = 0.0
    
    for prop in proposals:
        prop_score = 0.0
        transforms = prop.get("transforms", [])
        num_transforms += len(transforms)
        for t in transforms:
            t_type = t.get("type", "")
            t_id = t.get("id", 0)
            
            # Severity mapping
            t_score = get_transform_severity(t_type, t_id)
            if t_score > prop_score:
                prop_score = t_score
                
            if prop == proposals[0]:
                if t_type == "ENCR": 
                    first_encr_id = t_id
                    first_keylen = t.get("keylen", 0)
                elif t_type == "INTEG":
                    first_integ_id = t_id
                elif t_type == "PRF":
                    first_prf_id = t_id
                elif t_type == "DH":
                    first_dh_id = t_id
                    
        if prop_score > min_proposal_score:
            min_proposal_score = prop_score

    # Auth method mapping
    auth_method = session.get("auth_method", "")
    if auth_method == "PSK": am_val = 2
    elif auth_method == "RSA_SIG": am_val = 1
    elif auth_method == "EAP": am_val = 15
    elif auth_method == "ECDSA-256": am_val = 9
    elif auth_method == "ECDSA-384": am_val = 10
    else: am_val = 0

    # Packet deltas (extract up to 4)
    deltas = session.get("packet_deltas_ms", [])
    pd_1 = deltas[0] / 500.0 if len(deltas) > 0 else 0.0
    pd_2 = deltas[1] / 500.0 if len(deltas) > 1 else 0.0
    pd_3 = deltas[2] / 500.0 if len(deltas) > 2 else 0.0
    pd_4 = deltas[3] / 500.0 if len(deltas) > 3 else 0.0

    # Payload counts / length heuristic
    num_vendor_ids = len(session.get("vendor_ids", []))
    num_notify = len(session.get("notify_payloads", []))
    payload_count = len(proposals) + num_transforms + num_vendor_ids + num_notify + 1
    
    vpn_mode = session.get("vpn_mode", "TUNNEL")
    
    features = [
        min(first_encr_id / 20.0, 1.0),                  # 1
        min(first_keylen / 256.0, 1.0),                  # 2
        min(first_integ_id / 14.0, 1.0),                 # 3
        min(first_prf_id / 7.0, 1.0),                    # 4
        min(first_dh_id / 21.0, 1.0),                    # 5
        1.0 if session.get("ike_version", 2) == 2 else 0.0, # 6
        min(session.get("exchange_type", 34) / 37.0, 1.0),# 7
        min(len(proposals) / 10.0, 1.0),                 # 8
        min(num_transforms / 20.0, 1.0),                 # 9
        min(payload_count / 20.0, 1.0),                  # 10
        1.0 if session.get("aggressive_mode", False) else 0.0, # 11
        1.0 if session.get("nat_traversal", False) else 0.0,   # 12
        1.0 if session.get("fragmentation_negotiated", False) else 0.0,   # 13
        min(session.get("retransmit_count", 0) / 10.0, 1.0),   # 14
        pd_1, pd_2, pd_3, pd_4,                          # 15-18
        0.5, # payload_len_norm (heuristic approx)       # 19
        min_proposal_score,                              # 20
        1.0 if session.get("pfs_enabled", False) else 0.0, # 21
        min(am_val / 15.0, 1.0),                         # 22
        min((session.get("sa_lifetime_seconds") if session.get("sa_lifetime_seconds") is not None else 86400) / 86400.0, 1.0), # 23
        1.0 if num_vendor_ids > 0 else 0.0,              # 24
        1.0 if session.get("id_payload") else 0.0, # 25
        1.0 if vpn_mode == "TUNNEL" else 0.0,            # 26
        1.0 if session.get("ip_version", 4) == 6 else 0.0, # 27
        min(num_notify / 10.0, 1.0)                      # 28
    ]
    return features
