"""Metadata Exposure Analysis — evaluates passive leakage in session payloads."""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)

from typing import Any


def analyze_exposure(session: dict[str, Any]) -> dict[str, Any]:
    """
    Analyze a session for metadata exposure (Vendor IDs, ID Payloads).
    Returns a summary of the exposure.
    """
    vendor_ids = session.get("vendor_ids") or []
    id_payload = str(session.get("id_payload", ""))
    
    leaks = []
    
    # Analyze Vendor IDs
    # Common VPN vendor fingerprints
    fingerprints = {
        "Cisco": ["cisco", "09002689dfd6b712"],
        "StrongSwan": ["strongswan"],
        "Microsoft": ["microsoft", "1e2b516905991c7d7c96fcbfb587e461"],
        "Fortinet": ["fortinet"],
        "Checkpoint": ["checkpoint"],
        "SonicWall": ["sonicwall"],

    }
    
    identified_vendors = []
    for vid in vendor_ids:
        vid_lower = str(vid).lower()
        for vendor, signatures in fingerprints.items():
            if any(sig in vid_lower for sig in signatures):
                if vendor not in identified_vendors:
                    identified_vendors.append(vendor)
                    
    if identified_vendors:
        leaks.append({
            "type": "Vendor Fingerprint",
            "severity": "LOW",
            "details": f"Implementation identified as: {', '.join(identified_vendors)}",
        })
    elif vendor_ids:
        leaks.append({
            "type": "Unknown Vendor IDs",
            "severity": "INFO",
            "details": f"Session transmitted {len(vendor_ids)} unmapped vendor IDs",
        })
        
    # Analyze ID Payloads
    if "@" in id_payload:
        leaks.append({
            "type": "Email/User ID Leak",
            "severity": "MEDIUM",
            "details": f"ID payload contains email address structure",
        })
    elif "://" in id_payload or ".local" in id_payload or ".com" in id_payload:
        leaks.append({
            "type": "FQDN Leak",
            "severity": "MEDIUM",
            "details": f"ID payload reveals fully qualified domain name",
        })
        
    return {
        "total_leaks": len(leaks),
        "identified_vendors": identified_vendors,
        "leaks": leaks,
    }
