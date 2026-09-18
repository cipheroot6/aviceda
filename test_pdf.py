import sys
sys.path.append('backend')
import report
session = {
    "session_id": "test-123",
    "src_ip": "10.0.0.1",
    "dst_ip": "10.0.0.2",
    "ike_version": 2,
    "verdict": "CRITICAL",
    "risk_score": 0.92,
    "rule_hits": [
        {"rule_id": "R06", "severity": "CRITICAL", "description": "NULL encryption", "remediation": "Fix it"}
    ]
}
pdf = report.generate_technical_pdf(session)
print(f"Generated tech PDF size: {len(pdf)}")
pdf_batch = report.generate_batch_pdf([session])
print(f"Generated batch PDF size: {len(pdf_batch)}")
