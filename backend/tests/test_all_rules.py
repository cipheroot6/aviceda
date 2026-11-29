"""Comprehensive unit tests for all 22 deterministic security rules (R01-R22)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from rules.engine import evaluate
from rules.ruleset import RULES


def _base_safe_session() -> dict:
    return {
        "session_id": "rule-test-base",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "ike_version": 2,
        "exchange_type": 34,
        "aggressive_mode": False,
        "auth_method": "CERT",
        "proposals": [
            {
                "transforms": [
                    {"type": "ENCR", "name": "AES-GCM-16"},
                    {"type": "INTEG", "name": "NONE"},
                    {"type": "PRF", "name": "PRF-HMAC-SHA2-256"},
                    {"type": "DH", "name": "ECP-256"},
                ]
            }
        ],
        "cert_present": True,
        "pfs_enabled": True,
        "sa_lifetime_seconds": 3600,
        "child_sa_lifetime_seconds": 1800,
        "retransmit_count": 0,
        "vendor_ids": [],
        "id_payload": "vpn-gateway-01",
        "ip_version": 4,
        "fragmentation_negotiated": True,
    }


class TestAll22Rules(unittest.TestCase):
    def test_ruleset_has_22_rules(self) -> None:
        self.assertEqual(len(RULES), 22)

    def test_individual_rule_triggers(self) -> None:
        cases: list[tuple[str, dict]] = [
            ("R01", {"ike_version": 1}),
            ("R02", {"proposals": [{"transforms": [{"type": "ENCR", "name": "DES"}, {"type": "INTEG", "name": "SHA2-256"}, {"type": "DH", "name": "ECP-256"}]}]}),
            ("R03", {"proposals": [{"transforms": [{"type": "ENCR", "name": "AES-CBC"}, {"type": "INTEG", "name": "MD5"}, {"type": "DH", "name": "ECP-256"}]}]}),
            ("R04", {"proposals": [{"transforms": [{"type": "ENCR", "name": "AES-CBC"}, {"type": "INTEG", "name": "SHA2-256"}, {"type": "DH", "name": "MODP-1024"}]}]}),
            ("R05", {"aggressive_mode": True}),
            ("R06", {"proposals": [{"transforms": [{"type": "ENCR", "name": "NULL"}, {"type": "INTEG", "name": "SHA2-256"}, {"type": "DH", "name": "ECP-256"}]}]}),
            ("R07", {"proposals": [{"transforms": [{"type": "ENCR", "name": "AES-CBC"}, {"type": "INTEG", "name": "SHA1"}, {"type": "DH", "name": "ECP-256"}]}]}),
            ("R08", {"proposals": [{"transforms": [{"type": "ENCR", "name": "AES-CBC"}, {"type": "INTEG", "name": "SHA2-256"}, {"type": "DH", "name": "MODP-1536"}]}]}),
            ("R09", {"pfs_enabled": False}),
            ("R10", {"auth_method": "PSK", "pfs_enabled": False}),
            ("R11", {"proposals": [{"transforms": [{"type": "ENCR", "name": "AES-GCM-16"}]}, {"transforms": [{"type": "ENCR", "name": "DES"}]}]}),
            ("R12", {"retransmit_count": 6}),
            ("R13", {"sa_lifetime_seconds": 90000}),
            ("R14", {"child_sa_lifetime_seconds": 7200}),
            ("R15", {"esp_anti_replay_disabled": True}),
            ("R16", {"vpn_mode": "TRANSPORT", "is_gateway_to_gateway": True}),
            ("R17", {"ike_version": 1, "auth_method": "PSK", "aggressive_mode": True}),
            ("R18", {"vendor_ids": ["strongSwan 5.9.0"]}),
            ("R19", {"id_payload": "admin@corp.example.com"}),
            ("R20", {"sa_lifetime_seconds": None}),
            ("R21", {"ip_version": 6, "rfc4301_compliant_selectors": False}),
            ("R22", {"ike_version": 2, "fragmentation_negotiated": False}),
        ]

        for expected_rule_id, overrides in cases:
            with self.subTest(rule=expected_rule_id):
                sess = _base_safe_session()
                sess.update(overrides)
                res = evaluate(sess)
                hit_ids = {h["rule_id"] for h in res["rule_hits"]}
                self.assertIn(expected_rule_id, hit_ids, f"Expected {expected_rule_id} to trigger")


if __name__ == "__main__":
    unittest.main()
