import sys
import asyncio
sys.path.append('/home/cipheroot/allcode/vpn-analyzer/.venv/lib/python3.11/site-packages')
import vpn_parser
from backend.ml import infer
from backend.rules import engine
from backend.aggregator import aggregate

async def test():
    sessions, flows = vpn_parser.parse_pcap("testdata/s1_gold_voip.pcap")
    for s in sessions:
        print("Session:", s)
        sd = s.to_dict()
        rules = engine.evaluate(sd)
        model_a = infer.infer_a(sd)
        aggregate(rule_score=rules["rule_score"], ike_anomaly=model_a["anomaly_score"], traffic_type=None, model_a_confidence=model_a["confidence"], model_b_confidence=0.5)

asyncio.run(test())
