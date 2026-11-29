"""End-to-end pipeline tests: scenario PCAP generation -> Rust PyO3 -> Rules + ML -> DB -> API/PDF."""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["VPN_ANALYZER_DB"] = str(Path(_TMP_DIR.name) / "test_e2e.db")

import db.sessions as db  # noqa: E402
import main  # noqa: E402


def _load_pcap_generator():
    spec = importlib.util.spec_from_file_location(
        "gen_testdata_pcaps",
        ROOT_DIR / "scripts" / "gen-testdata-pcaps.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestEndToEndPcapPipeline(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        await db.init_db()

    async def asyncTearDown(self) -> None:
        await db.close_db()

    async def test_generated_scenario_pcaps_end_to_end(self) -> None:
        try:
            import vpn_parser
        except ImportError:
            self.skipTest("vpn_parser PyO3 extension not built in this environment")

        gen = _load_pcap_generator()
        pcap_dir = Path(_TMP_DIR.name) / "pcaps"
        pcap_dir.mkdir(parents=True, exist_ok=True)
        gen.TESTDATA = pcap_dir
        gen.main()

        pcap_files = sorted(pcap_dir.glob("*.pcap"))
        self.assertGreaterEqual(len(pcap_files), 7)

        ingested_session_ids: list[str] = []
        for pcap_path in pcap_files:
            sessions, flows = vpn_parser.parse_pcap(str(pcap_path))
            for sess in sessions:
                enriched = await main.process_session(sess)
                ingested_session_ids.append(enriched["session_id"])
            for flow in flows:
                await main.process_flow(flow)

        self.assertGreaterEqual(len(ingested_session_ids), 1)

        # Verify stats, batch stats, threat matrix, metadata exposure, flows, and batch PDF.
        stats = await main.stats()
        self.assertGreaterEqual(stats["session_count"], len(ingested_session_ids))

        batch_stats = await main.stats_batch(main.BatchStatsRequest(session_ids=ingested_session_ids))
        self.assertGreaterEqual(batch_stats["session_count"], 1)

        matrix = await main.get_threat_matrix()
        self.assertIn("matrix", matrix)

        exposure = await main.get_metadata_exposure()
        self.assertIn("exposures", exposure)

        flows_resp = await main.list_flows()
        self.assertIn("items", flows_resp)

        batch_pdf_resp = await main.get_batch_report_pdf()
        self.assertEqual(batch_pdf_resp.media_type, "application/pdf")
        self.assertTrue(batch_pdf_resp.body.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
