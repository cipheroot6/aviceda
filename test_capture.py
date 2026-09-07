import asyncio
import vpn_parser
import time
import subprocess

async def main():
    def on_session(s):
        print("SESSION:", s.to_dict())
    
    def on_flow(f):
        print("FLOW:", f.to_dict())

    print("Starting capture on br-vpn...")
    await asyncio.to_thread(vpn_parser.start_live_capture, "br-vpn", on_session, on_flow)
    
    print("Sending pings...")
    subprocess.run(["ip", "netns", "exec", "vpn-left", "ping", "-c", "60", "-i", "0.1", "10.0.0.2"], check=False)
    
    print("Stopping capture...")
    await asyncio.to_thread(vpn_parser.stop_capture)
    print("Done")

if __name__ == "__main__":
    asyncio.run(main())
