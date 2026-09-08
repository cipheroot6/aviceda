import sys
import asyncio
sys.path.append('/home/cipheroot/allcode/vpn-analyzer/.venv/lib/python3.11/site-packages')
import vpn_parser
import time

def on_session(s):
    print("SESSION", s)

def on_flow(f):
    print("FLOW", f)

vpn_parser.start_live_capture("br-vpn", on_session, on_flow)
print("Started. Waiting 10s...")
time.sleep(10)
vpn_parser.stop_capture()
print("Done.")
