"""Unit tests for ML feature extractors and ONNX inference (Models A, B, C)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.features_a import extract_ike_features
from ml.features_b import extract_esp_features
from ml.features_c import extract_cipher_features
from ml.infer import TRAFFIC_CLASSES, _load_session, infer_a, infer_b, infer_c


def _sample_session() -> dict:
    return {
        "session_id": "ml-sess-001",
        "ike_version": 2,
        "exchange_type": 34,
        "aggressive_mode": False,
        "proposals": [{"enc": "AES_GCM_16", "key_len": 256, "integ": "NONE", "dh": "ECP_256"}],
        "selected_proposal": {"enc": "AES_GCM_16", "key_len": 256, "integ": "NONE", "dh": "ECP_256"},
        "packet_count": 6,
        "retransmit_count": 0,
        "duration_ms": 150.0,
        "rule_score": 0.0,
    }


def _sample_flow() -> dict:
    return {
        "flow_id": "ml-flow-001",
        "spi": "0x12345678",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "packet_count": 100,
        "byte_count": 48000,
        "duration_ms": 2000.0,
        "avg_pkt_size": 480.0,
        "pkt_size_std": 120.0,
        "iat_mean_ms": 20.0,
        "iat_std_ms": 5.0,
        "pps": 50.0,
        "bps": 192000.0,
        "burst_ratio": 1.2,
    }


class TestMLInference(unittest.TestCase):
    def test_feature_vector_dimensions(self) -> None:
        ike_vec = extract_ike_features(_sample_session())
        self.assertEqual(len(ike_vec), 28)

        esp_vec = extract_esp_features(_sample_flow())
        self.assertEqual(len(esp_vec), 16)

        cipher_vec = extract_cipher_features(_sample_flow())
        self.assertGreater(len(cipher_vec), 0)

    def test_infer_a_output_shape(self) -> None:
        res = infer_a(_sample_session())
        self.assertIn("anomaly_score", res)
        self.assertIn("label", res)
        self.assertIn("confidence", res)
        self.assertGreaterEqual(res["anomaly_score"], 0.0)
        self.assertLessEqual(res["anomaly_score"], 1.0)
        self.assertIn(res["label"], ("benign", "suspicious", "malicious"))

    def test_infer_b_output_shape(self) -> None:
        res = infer_b(_sample_flow())
        self.assertIn("traffic_type", res)
        self.assertIn("confidence", res)
        self.assertIn("distribution", res)
        self.assertIn(res["traffic_type"], TRAFFIC_CLASSES)
        self.assertEqual(set(res["distribution"].keys()), set(TRAFFIC_CLASSES))

    def test_infer_c_output_shape(self) -> None:
        res = infer_c(_sample_flow())
        self.assertIn("likely_cipher_mode", res)
        self.assertIn("likely_key_length_class", res)
        self.assertIn("confidence", res)

    def test_load_session_graceful_fallback_on_corrupt_or_incomplete_onnx(self) -> None:
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".onnx") as tmp:
            tmp.write(b"not-a-valid-onnx-or-missing-external-data")
            tmp.flush()
            self.assertIsNone(_load_session(Path(tmp.name)))


if __name__ == "__main__":
    unittest.main()
