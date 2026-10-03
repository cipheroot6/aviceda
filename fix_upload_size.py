with open("backend/main.py", "r") as f:
    content = f.read()

import re

# Add size limit check
upload_handler = """@app.post("/upload")
async def upload_pcap(request: Request, file: UploadFile = File(...), _: None = Depends(_check_rate_limit)) -> dict[str, Any]:
    \"\"\"Upload a .pcap, parse it via vpn_parser, and process all sessions/flows.\"\"\"
    if vpn_parser is None:
        raise HTTPException(status_code=503, detail="vpn_parser extension not available")

    # Enforce maximum upload size (e.g., 50MB) to prevent memory/disk exhaustion DoS
    MAX_SIZE = 50 * 1024 * 1024
    
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        copied = 0
        while chunk := file.file.read(8192):
            copied += len(chunk)
            if copied > MAX_SIZE:
                tmp.close()
                import os
                os.unlink(tmp.name)
                raise HTTPException(status_code=413, detail="File too large. Maximum size is 50MB.")
            tmp.write(chunk)
        path = tmp.name"""

content = re.sub(r'@app.post\("/upload"\)\nasync def upload_pcap.*?path = tmp\.name', upload_handler, content, flags=re.DOTALL)

with open("backend/main.py", "w") as f:
    f.write(content)
