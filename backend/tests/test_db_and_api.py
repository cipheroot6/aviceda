"""Integration tests for async SQLite DB, FastAPI endpoints, PDF/HTML reports, and PyO3 vpn_parser."""

from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Isolate DB in a temporary file before importing db.sessions / main.
_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["VPN_ANALYZER_DB"] = str(Path(_TMP_DIR.name) / "test_vpn_analyzer.db")

import db.sessions as db  # noqa: E402
import main  # noqa: E402
from report import generate_executive_pdf, generate_html_report, generate_technical_pdf  # noqa: E402


def _build_minimal_ikev2_pcap() -> bytes:
    """Build a minimal Ethernet + IPv4 + UDP/500 + IKEv2 IKE_SA_INIT pcap."""
    # Minimal 28-byte IKEv2 header:
    # init_spi(8) + resp_spi(8) + next_payload(1)=0 + version(1)=0x20 + exch(1)=34 + flags(1)=8 + msg_id(4)=0 + length(4)=28
    ike_hdr = struct.pack("!8s8sBBBBII", b"\x11" * 8, b"\x00" * 8, 0, 0x20, 34, 0x08, 0, 28)
    udp_len = 8 + len(ike_hdr)
    udp_hdr = struct.pack("!HHHH", 500, 500, udp_len, 0)
    ip_total = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        1,
        0,
        64,
        17,
        0,
        b"\x0a\x00\x00\x01",
        b"\x0a\x00\x00\x02",
    )
    eth_hdr = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)
    frame = eth_hdr + ip_hdr + udp_hdr + ike_hdr
    # Global pcap header (little-endian, LINKTYPE_ETHERNET=1) + packet header
    pcap_global = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkt_hdr = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))
    return pcap_global + pkt_hdr + frame


class TestDBAndAPI(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        await db.init_db()

    async def asyncTearDown(self) -> None:
        await db.close_db()

    async def test_health_and_empty_stats(self) -> None:
        health = await main.health()
        self.assertEqual(health["status"], "ok")

        stats = await main.stats()
        self.assertIn("session_count", stats)
        self.assertIn("verdict_counts", stats)

    async def test_session_roundtrip_and_reports(self) -> None:
        sample_session = {
            "session_id": "api-sess-001",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "ike_version": 2,
            "exchange_type": "IKE_SA_INIT",
            "aggressive_mode": False,
            "proposals": [{"enc": "AES_GCM_16", "key_len": 256, "integ": "NONE", "dh": "ECP_256"}],
            "selected_proposal": {"enc": "AES_GCM_16", "key_len": 256, "integ": "NONE", "dh": "ECP_256"},
            "cert_present": True,
            "pfs_present": True,
            "retransmit_count": 0,
            "packet_count": 4,
            "duration_ms": 100.0,
            "rule_hits": [],
            "risk_score": 0.1,
            "verdict": "SAFE",
        }
        await db.insert_session(sample_session)
        await db.update_session_risk(
            session_id="api-sess-001",
            risk_score=0.1,
            verdict="SAFE",
            ai_confidence=0.85,
            esp_penalty=0.0,
            traffic_type="VoIP",
            traffic_confidence=0.9,
        )

        listed = await main.list_sessions()
        self.assertGreaterEqual(listed["count"], 1)
        self.assertGreaterEqual(len(listed["items"]), 1)

        fetched = await main.get_session("api-sess-001")
        self.assertEqual(fetched["session_id"], "api-sess-001")

        exec_pdf = generate_executive_pdf(fetched)
        self.assertTrue(exec_pdf.startswith(b"%PDF"))

        tech_pdf = generate_technical_pdf(fetched)
        self.assertTrue(tech_pdf.startswith(b"%PDF"))

        html = generate_html_report(fetched)
        self.assertIn("api-sess-001", html)

    async def test_pyo3_vpn_parser_pcap_ingestion(self) -> None:
        try:
            import vpn_parser
        except ImportError:
            self.skipTest("vpn_parser PyO3 extension not built in this environment")

        pcap_path = Path(_TMP_DIR.name) / "minimal_ikev2.pcap"
        pcap_path.write_bytes(_build_minimal_ikev2_pcap())

        sessions, flows = vpn_parser.parse_pcap(str(pcap_path))
        self.assertIsInstance(sessions, list)
        self.assertIsInstance(flows, list)
        self.assertGreaterEqual(len(sessions), 1)


if __name__ == "__main__":
    unittest.main()
