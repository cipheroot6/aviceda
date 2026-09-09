"""Threat Matrix Builder — maps rule hits to MITRE-ATT&CK-style IPsec tactics."""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)

from typing import Any

# Mapping of Tactic to a list of Rule IDs
TACTIC_MAPPING = {
    "Credential Access": ["R05", "R10", "R17"],
    "Cryptographic Attack": ["R02", "R03", "R04", "R06", "R07", "R08"],
    "Downgrade Attack": ["R01", "R11"],
    "Replay Attack": ["R12", "R15"],
    "Reconnaissance": ["R18", "R19"],
    "Denial of Service": ["R12"],
    "Persistent Access": ["R13", "R14", "R20"],
    "Evasion": ["R21", "R22"],
}


def build_matrix(rule_hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Build a threat matrix grid from rule hits.
    Returns a list of dicts: {"tactic": str, "hits": list[hit_dict], "severity": str}
    """
    matrix: list[dict[str, Any]] = []
    
    # Severity ordering for calculating the maximum severity per tactic
    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "NONE": -1}
    
    for tactic, rule_ids in TACTIC_MAPPING.items():
        # Find all unique hits that match the rule IDs for this tactic
        tactic_hits = []
        seen_rules = set()
        for hit in rule_hits:
            rid = hit.get("rule_id")
            if rid in rule_ids and rid not in seen_rules:
                seen_rules.add(rid)
                tactic_hits.append(hit)
        
        if tactic_hits:
            max_sev = max(tactic_hits, key=lambda h: severity_rank.get(h.get("severity", "INFO"), 0))
            matrix.append({
                "tactic": tactic,
                "hits": tactic_hits,
                "severity": max_sev.get("severity", "INFO"),
            })
            
    # Sort the matrix by highest severity first
    matrix.sort(key=lambda x: severity_rank.get(x["severity"], -1), reverse=True)
    return matrix
