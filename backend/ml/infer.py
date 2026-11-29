"""ONNX inference for Model A (IKE anomaly) and Model B (ESP traffic classifier).

Model A: 1D CNN, 28-dim feature vector -> {anomaly_score, label, confidence}.
Model B: XGBoost, 16-dim feature vector -> {traffic_type, confidence, distribution}.

Models are optional at runtime: if the .onnx file is absent (not yet trained /
exported), a deterministic placeholder is returned so the ingestion pipeline
remains functional. When present, onnxruntime performs local CPU inference.
"""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)


from pathlib import Path
from typing import Any

import numpy as np

from .features_a import extract_ike_features
from .features_b import extract_esp_features
from .features_c import extract_cipher_features

try:
    import onnxruntime as ort
except ImportError:  # pragma: no cover - onnxruntime is a declared dep
    ort = None  # type: ignore[assignment]

MODEL_DIR = Path(__file__).resolve().parent
MODEL_A_PATH = MODEL_DIR / "model_a.onnx"
MODEL_B_PATH = MODEL_DIR / "model_b.onnx"
MODEL_C_PATH = MODEL_DIR / "model_c.onnx"

# Model B traffic classes (plan_rust.md §4.4).
TRAFFIC_CLASSES = ("VoIP", "VideoStream", "WebBrowsing", "Email", "ICMP", "WhatsApp")

# Placeholder anomaly label when Model A is unavailable.
_PLACEHOLDER_LABEL = "suspicious"


def _load_session(path: Path) -> Any | None:
    """Return an onnxruntime InferenceSession, or None if unavailable."""
    if ort is None or not path.exists():
        return None
    try:
        return ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    except Exception as exc:
        logger.warning(f"Failed to load ONNX model {path.name}; falling back to heuristic: {exc}")
        return None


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

    features_list = extract_ike_features(session)
    features = np.array(features_list, dtype=np.float32)
    input_name = sess.get_inputs()[0].name
    output = sess.run(None, {input_name: features.reshape(1, -1)})[0]
    probs = np.asarray(output).reshape(-1)
    label_idx = int(np.argmax(probs))
    labels = ("benign", "suspicious", "malicious")
    
    # Anomaly score should be the sum of suspicious and malicious probabilities,
    # or simply 1.0 - benign_probability.
    anomaly_score = float(1.0 - probs[0]) if len(probs) > 0 else 0.0
    
    result = {
        "anomaly_score": anomaly_score,
        "label": labels[label_idx] if label_idx < len(labels) else _PLACEHOLDER_LABEL,
        "confidence": float(probs[label_idx]),
    }
    logger.debug(f"Model A (IKE) inference: {result}")
    return result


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
            "distribution": {cls: (1.0 / len(TRAFFIC_CLASSES)) for cls in TRAFFIC_CLASSES},
        }

    features_list = extract_esp_features(flow)
    features = np.array(features_list, dtype=np.float32)
    input_name = sess.get_inputs()[0].name
    
    # XGBoost ONNX model (without zipmap) returns:
    # [0] -> label array (e.g. [2])
    # [1] -> probabilities tensor array (e.g. [[0.1, 0.0, 0.8, ...]])
    outputs = sess.run(None, {input_name: features.reshape(1, -1)})
    
    # If the model has 2 outputs (typical for XGBoost), grab the probabilities at index 1
    # If it has 1 output (maybe another CNN architecture in the future), grab index 0
    probs_idx = 1 if len(outputs) > 1 else 0
    raw_probs = outputs[probs_idx]
    
    if isinstance(raw_probs, list) and isinstance(raw_probs[0], dict):
        # ZipMap output format: list of dicts (one per batch item)
        prob_dict = raw_probs[0]
        probs = np.array([prob_dict.get(i, prob_dict.get(str(i), 0.0)) for i in range(len(TRAFFIC_CLASSES))])
    else:
        # Standard tensor array format
        probs = np.asarray(raw_probs).reshape(-1)

    # Validate output shape
    if len(probs) < len(TRAFFIC_CLASSES):
        logger.warning(f"Model B output has {len(probs)} classes, expected {len(TRAFFIC_CLASSES)}")
        probs = np.pad(probs, (0, len(TRAFFIC_CLASSES) - len(probs)))
    elif len(probs) > len(TRAFFIC_CLASSES):
        probs = probs[:len(TRAFFIC_CLASSES)]

    label_idx = int(np.argmax(probs))
    confidence = float(probs[label_idx])
    if confidence > 1.0 or confidence < 0.0:
        logger.warning(f"Model output has invalid confidence {confidence}, clamping")
        confidence = max(0.0, min(1.0, confidence))

    result = {
        "traffic_type": TRAFFIC_CLASSES[label_idx] if label_idx < len(TRAFFIC_CLASSES) else "WebBrowsing",
        "confidence": confidence,
        "distribution": {cls: float(p) for cls, p in zip(TRAFFIC_CLASSES, probs)},
    }
    logger.debug(f"Model B (ESP) inference: type={result['traffic_type']}, conf={result['confidence']:.3f}")
    return result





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

    features = np.array(extract_cipher_features(flow), dtype=np.float32)
    input_name = sess.get_inputs()[0].name
    
    # Logistic Regression ONNX output
    # outputs[0] is labels, outputs[1] is probabilities dict
    outputs = sess.run(None, {input_name: features.reshape(1, -1)})
    
    probs_idx = 1 if len(outputs) > 1 else 0
    raw_probs = outputs[probs_idx]
    
    modes = ("AES-GCM", "AES-CBC", "ChaCha20-Poly1305", "3DES-CBC")
    
    if isinstance(raw_probs, list) and isinstance(raw_probs[0], dict):
        prob_dict = raw_probs[0]
        probs = np.array([prob_dict.get(i, prob_dict.get(str(i), 0.0)) for i in range(len(modes))])
    else:
        probs = np.asarray(raw_probs).reshape(-1)

    # Validate output shape
    if len(probs) < len(modes):
        logger.warning(f"Model C output has {len(probs)} classes, expected {len(modes)}")
        probs = np.pad(probs, (0, len(modes) - len(probs)))
    elif len(probs) > len(modes):
        probs = probs[:len(modes)]
        
    label_idx = int(np.argmax(probs))
    confidence = float(probs[label_idx])
    if confidence > 1.0 or confidence < 0.0:
        logger.warning(f"Model output has invalid confidence {confidence}, clamping")
        confidence = max(0.0, min(1.0, confidence))

    return {
        "likely_cipher_mode": modes[label_idx] if label_idx < len(modes) else "AES-GCM",
        "likely_key_length_class": "256-bit",  # Model C could output a tuple, simplifying here
        "confidence": confidence,
    }
