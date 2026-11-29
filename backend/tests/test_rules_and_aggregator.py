"""Unit tests for deterministic rule engine, threat matrix, metadata exposure, and risk aggregator."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from aggregator import CRITICAL, SAFE, WARN, aggregate, esp_penalty_for, verdict_for
from rules.engine import COMPLIANCE_BASELINES, evaluate
from rules.metadata_exposure import analyze_exposure
from rules.threat_matrix import build_matrix


def _safe_ikev2_session() -> dict:
    return {
        "session_id": "sess-safe-001",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "ike_version": 2,
        "exchange_type": "IKE_SA_INIT",
        "aggressive_mode": False,
        "proposals": [
            {
                "enc": "AES_GCM_16",
                "key_len": 256,
                "integ": "NONE",
                "prf": "PRF_HMAC_SHA2_256",
                "dh": "ECP_256",
            }
        ],
        "selected_proposal": {
            "enc": "AES_GCM_16",
            "key_len": 256,
            "integ": "NONE",
            "prf": "PRF_HMAC_SHA2_256",
            "dh": "ECP_256",
        },
        "cert_present": True,
        "pfs_present": True,
        "sa_lifetime_seconds": 3600,
        "retransmit_count": 0,
        "packet_count": 4,
        "duration_ms": 120.0,
        "nat_t_detected": False,
        "vendor_ids": [],
        "init_spi": "0x1122334455667788",
        "resp_spi": "0x8877665544332211",
    }


def _critical_ikev1_session() -> dict:
    return {
        "session_id": "sess-crit-001",
        "src_ip": "192.168.1.50",
        "dst_ip": "10.0.0.2",
        "ike_version": 1,
        "exchange_type": "AGGRESSIVE",
        "aggressive_mode": True,
        "proposals": [
            {
                "enc": "DES_CBC",
                "key_len": 56,
                "integ": "MD5",
                "prf": "MD5",
                "dh": "MODP_768",
            }
        ],
        "selected_proposal": {
            "enc": "DES_CBC",
            "key_len": 56,
            "integ": "MD5",
            "prf": "MD5",
            "dh": "MODP_768",
        },
        "cert_present": False,
        "pfs_present": False,
        "retransmit_count": 12,
        "packet_count": 20,
        "duration_ms": 5000.0,
        "nat_t_detected": False,
        "vendor_ids": ["strongSwan 5.9.0"],
        "init_spi": "0xaaaaaaaaaaaaaaaa",
        "resp_spi": "0x0000000000000000",
    }


class TestRuleEngine(unittest.TestCase):
    def test_safe_ikev2_session_has_no_hits(self) -> None:
        result = evaluate(_safe_ikev2_session())
        self.assertEqual(result["rule_hits"], [])
        self.assertEqual(result["max_severity"], "NONE")
        self.assertEqual(result["rule_score"], 0.0)
        for baseline in COMPLIANCE_BASELINES:
            self.assertEqual(result["compliance_summary"][baseline], "COMPLIANT")

    def test_critical_ikev1_session_triggers_rules(self) -> None:
        result = evaluate(_critical_ikev1_session())
        self.assertGreater(len(result["rule_hits"]), 0)
        self.assertEqual(result["max_severity"], "CRITICAL")
        self.assertEqual(result["rule_score"], 1.0)
        for baseline in COMPLIANCE_BASELINES:
            self.assertEqual(result["compliance_summary"][baseline], "NON_COMPLIANT")

    def test_threat_matrix_and_metadata_exposure(self) -> None:
        crit = _critical_ikev1_session()
        eval_res = evaluate(crit)
        matrix = build_matrix(eval_res["rule_hits"])
        self.assertIsInstance(matrix, list)

        exposure = analyze_exposure(crit)
        self.assertIsInstance(exposure, dict)


class TestRiskAggregator(unittest.TestCase):
    def test_verdict_thresholds(self) -> None:
        self.assertEqual(verdict_for(0.0), SAFE)
        self.assertEqual(verdict_for(0.349), SAFE)
        self.assertEqual(verdict_for(0.35), WARN)
        self.assertEqual(verdict_for(0.699), WARN)
        self.assertEqual(verdict_for(0.70), CRITICAL)
        self.assertEqual(verdict_for(1.0), CRITICAL)

    def test_esp_penalty_lookup(self) -> None:
        self.assertEqual(esp_penalty_for(None), 0.0)
        self.assertEqual(esp_penalty_for("WebBrowsing"), 0.0)
        self.assertEqual(esp_penalty_for("ICMP"), 0.80)
        self.assertEqual(esp_penalty_for("UnknownType"), 0.0)

    def test_aggregate_formula(self) -> None:
        res = aggregate(
            rule_score=1.0,
            ike_anomaly=1.0,
            traffic_type="ICMP",
            model_a_confidence=0.8,
            model_b_confidence=0.6,
        )
        expected = (1.0 * 0.55) + (1.0 * 0.35) + (0.80 * 0.10)
        self.assertAlmostEqual(res.risk_score, expected, places=6)
        self.assertEqual(res.verdict, CRITICAL)
        self.assertAlmostEqual(res.ai_confidence, 0.7, places=6)


if __name__ == "__main__":
    unittest.main()
