"""ONNX inference for Model A (IKE anomaly) and Model B (ESP traffic classifier).

Model A: 1D CNN, 28-dim feature vector -> {anomaly_score, label, confidence}.
Model B: XGBoost, 16-dim feature vector -> {traffic_type, confidence, distribution}.

Models are optional at runtime: if the .onnx file is absent (not yet trained /
exported), a deterministic placeholder is returned so the ingestion pipeline
remains functional. When present, onnxruntime performs local CPU inference.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np

try:
    import onnxruntime as ort
except ImportError:  # pragma: no cover - onnxruntime is a declared dep
    ort = None  # type: ignore[assignment]

MODEL_DIR = Path(__file__).resolve().parent
MODEL_A_PATH = MODEL_DIR / "model_a.onnx"
MODEL_B_PATH = MODEL_DIR / "model_b.onnx"
MODEL_C_PATH = MODEL_DIR / "model_c.onnx"

# Model B traffic classes (plan_rust.md §4.4).
TRAFFIC_CLASSES = ("VoIP", "VideoStream", "WebBrowsing", "Email", "ICMP", "Chat")

# Placeholder anomaly label when Model A is unavailable.
_PLACEHOLDER_LABEL = "suspicious"


def _load_session(path: Path) -> Any | None:
    """Return an onnxruntime InferenceSession, or None if unavailable."""
    if ort is None or not path.exists():
        return None
    return ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])


def infer_a(session: dict[str, Any]) -> dict[str, Any]:
    """Run Model A (IKE behavioral anomaly) on a session dict.

    Returns ``{anomaly_score, label, confidence}``. Falls back to a placeholder
    when ``model_a.onnx`` is not present.
    """
    sess = _load_session(MODEL_A_PATH)
    if sess is None:
        # Placeholder: derive a heuristic anomaly score from rule severity.
        rule_score = float(session.get("rule_score", 0.0))
        anomaly_score = min(1.0, rule_score * 0.9 + 0.05)
        return {
            "anomaly_score": anomaly_score,
            "label": _PLACEHOLDER_LABEL,
            "confidence": 0.5,
        }

    features = _features_a(session)
    input_name = sess.get_inputs()[0].name
    output = sess.run(None, {input_name: features.reshape(1, -1).astype(np.float32)})[0]
    probs = np.asarray(output).reshape(-1)
    label_idx = int(np.argmax(probs))
    labels = ("benign", "suspicious", "malicious")
    return {
        "anomaly_score": float(probs[label_idx]),
        "label": labels[label_idx] if label_idx < len(labels) else _PLACEHOLDER_LABEL,
        "confidence": float(probs[label_idx]),
    }


def infer_b(flow: dict[str, Any]) -> dict[str, Any]:
    """Run Model B (ESP traffic classifier) on a flow dict.

    Returns ``{traffic_type, confidence, distribution}``. Falls back to a
    placeholder when ``model_b.onnx`` is not present.
    """
    sess = _load_session(MODEL_B_PATH)
    if sess is None:
        # Placeholder: default to WebBrowsing with low confidence.
        return {
            "traffic_type": "WebBrowsing",
            "confidence": 0.5,
            "distribution": {cls: 0.0 for cls in TRAFFIC_CLASSES},
        }

    features = _features_b(flow)
    input_name = sess.get_inputs()[0].name
    output = sess.run(None, {input_name: features.reshape(1, -1).astype(np.float32)})[0]
    probs = np.asarray(output).reshape(-1)
    label_idx = int(np.argmax(probs))
    return {
        "traffic_type": TRAFFIC_CLASSES[label_idx] if label_idx < len(TRAFFIC_CLASSES) else "WebBrowsing",
        "confidence": float(probs[label_idx]),
        "distribution": {cls: float(p) for cls, p in zip(TRAFFIC_CLASSES, probs)},
    }


def _features_a(session: dict[str, Any]) -> np.ndarray:
    """Build a 28-dim feature vector from a session dict (plan_rust.md §6.1)."""
    proposals = session.get("proposals", []) or []
    encr_ids = [t.get("id", 0) for p in proposals for t in p.get("transforms", []) if t.get("type") == "ENCR"]
    integ_ids = [t.get("id", 0) for p in proposals for t in p.get("transforms", []) if t.get("type") == "INTEG"]
    prf_ids = [t.get("id", 0) for p in proposals for t in p.get("transforms", []) if t.get("type") == "PRF"]
    dh_ids = [t.get("id", 0) for p in proposals for t in p.get("transforms", []) if t.get("type") == "DH"]
    deltas = session.get("packet_deltas_ms", []) or []

    features = np.zeros(28, dtype=np.float32)
    features[0] = (encr_ids[0] if encr_ids else 0) / 256.0
    features[1] = 0.5  # encr_keylen_norm (placeholder)
    features[2] = (integ_ids[0] if integ_ids else 0) / 256.0
    features[3] = (prf_ids[0] if prf_ids else 0) / 256.0
    features[4] = (dh_ids[0] if dh_ids else 0) / 256.0
    features[5] = float(session.get("ike_version", 0))
    features[6] = float(session.get("exchange_type", 0)) / 37.0
    features[7] = len(proposals) / 10.0
    features[8] = sum(len(p.get("transforms", [])) for p in proposals) / 20.0
    features[9] = 0.0  # payload_count_norm (placeholder)
    features[10] = 1.0 if session.get("aggressive_mode") else 0.0
    features[11] = 1.0 if session.get("nat_traversal") else 0.0
    features[12] = 0.0  # has_fragmentation (placeholder)
    features[13] = float(session.get("retransmit_count", 0)) / 10.0
    for i, d in enumerate(deltas[:4]):
        features[14 + i] = min(1.0, d / 500.0)
    features[18] = 0.0  # payload_len_norm (placeholder)
    features[19] = 0.0  # min_proposal_score (placeholder)
    features[20] = 1.0 if session.get("pfs_enabled") else 0.0
    features[21] = 0.0  # auth_method_norm (placeholder)
    features[22] = min(1.0, float(session.get("sa_lifetime_seconds", 0) or 0) / 86400.0)
    features[23] = 1.0 if session.get("vendor_ids") else 0.0
    features[24] = 0.0  # has_identity_payload (placeholder)
    features[25] = 1.0 if session.get("vpn_mode") == "TUNNEL" else 0.0
    features[26] = 1.0 if session.get("ip_version") == 6 else 0.0
    features[27] = len(session.get("notify_payloads", []) or []) / 10.0
    return features


def _features_b(flow: dict[str, Any]) -> np.ndarray:
    """Build a 16-dim feature vector from a flow dict (plan_rust.md §6.2)."""
    sizes = flow.get("pkt_sizes", []) or []
    iats = flow.get("inter_arrival_ms", []) or []
    pkt_count = float(flow.get("pkt_count", 0) or 0)
    byte_count = float(flow.get("byte_count", 0) or 0)
    duration = float(flow.get("duration_s", 0) or 0)

    features = np.zeros(16, dtype=np.float32)
    if sizes:
        arr = np.asarray(sizes, dtype=np.float32)
        features[0] = float(arr.mean()) / 1500.0
        features[1] = float(arr.std()) / 1500.0
        features[2] = float(arr.min()) / 1500.0
        features[3] = float(arr.max()) / 1500.0
        features[7] = float((arr < 100).mean())
        features[8] = float((arr > 1000).mean())
    if duration > 0:
        features[4] = min(1.0, np.log1p(pkt_count / duration) / 10.0)
        features[5] = min(1.0, np.log1p(byte_count / duration) / 20.0)
        features[6] = min(1.0, duration / 300.0)
    if iats:
        iat = np.asarray(iats, dtype=np.float32)
        features[9] = min(1.0, np.log1p(float(iat.mean())) / 10.0)
        features[10] = min(1.0, np.log1p(float(iat.std())) / 10.0)
        features[11] = float((iat < 10).mean())
    total = flow.get("outbound_pkts", 0) + flow.get("inbound_pkts", 0)
    features[12] = (flow.get("outbound_pkts", 0) / total) if total else 0.0
    features[13] = 0.0  # periodicity_score (placeholder)
    features[14] = 0.0  # size_entropy (placeholder)
    features[15] = 0.0  # bidir_ratio (placeholder)
    return features


def infer_c(flow: dict[str, Any]) -> dict[str, Any]:
    """Run Model C (Cipher Suite Inferrer) on a flow dict.
    
    Returns ``{likely_cipher_mode, likely_key_length_class, confidence}``.
    Falls back to a placeholder when ``model_c.onnx`` is not present.
    """
    sess = _load_session(MODEL_C_PATH)
    if sess is None:
        # Placeholder fallback logic for Model C
        return {
            "likely_cipher_mode": "AES-GCM",
            "likely_key_length_class": "256-bit",
            "confidence": 0.5,
        }

    features = _features_c(flow)
    input_name = sess.get_inputs()[0].name
    output = sess.run(None, {input_name: features.reshape(1, -1).astype(np.float32)})[0]
    probs = np.asarray(output).reshape(-1)
    label_idx = int(np.argmax(probs))
    modes = ("AES-GCM", "AES-CBC", "ChaCha20-Poly1305", "3DES-CBC")
    return {
        "likely_cipher_mode": modes[label_idx] if label_idx < len(modes) else "AES-GCM",
        "likely_key_length_class": "256-bit",  # Model C could output a tuple, simplifying here
        "confidence": float(probs[label_idx]),
    }


def _features_c(flow: dict[str, Any]) -> np.ndarray:
    """Build a 10-dim feature vector from a flow dict (plan_rust.md §4.5)."""
    # Uses a subset of the ESP flow features (e.g. packet sizes, inter-arrival times)
    # similar to Model B but specifically tailored for cipher block size inference.
    features = np.zeros(10, dtype=np.float32)
    sizes = flow.get("pkt_sizes", []) or []
    if sizes:
        arr = np.asarray(sizes, dtype=np.float32)
        features[0] = float(arr.mean()) / 1500.0
        features[1] = float(arr.std()) / 1500.0
        # Placeholder heuristics for block size alignment (16-byte blocks)
        features[2] = float(sum(1 for s in sizes if s % 16 == 0)) / len(sizes)
        features[3] = float(arr.min()) / 1500.0
        features[4] = float(arr.max()) / 1500.0
    return features
