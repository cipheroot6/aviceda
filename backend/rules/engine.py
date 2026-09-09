"""Rule engine — evaluates a session dict against the ruleset (plan_rust.md §4.2).

Accepts the session dict produced by ``session.to_dict()`` (plus any risk fields
already attached) and returns rule hits, max severity, and a normalized rule score.
"""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)


from typing import Any

from .ruleset import RULES, SEVERITY_WEIGHTS

# Compliance baselines reported in the rule output.
COMPLIANCE_BASELINES = ("nist_sp_800_77", "rfc_8247", "anssi_bp028")


def _compliance_summary(rule_hits: list[dict[str, Any]]) -> dict[str, str]:
    """Derive a coarse compliance summary from the severities of hits."""
    worst = max((SEVERITY_WEIGHTS.get(h["severity"], 0.0) for h in rule_hits), default=0.0)
    status = "NON_COMPLIANT" if worst >= 0.45 else ("PARTIAL" if worst > 0.0 else "COMPLIANT")
    return {baseline: status for baseline in COMPLIANCE_BASELINES}


def evaluate(session: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a session dict against all rules.

    Returns a dict with ``rule_hits``, ``max_severity``, ``rule_score``, and
    ``compliance_summary`` keys.
    """
    rule_hits: list[dict[str, Any]] = []
    for rule in RULES:
        hit = rule(session)
        if hit is not None:
            rule_hits.append(hit)

    max_severity = "NONE"
    rule_score = 0.0
    if rule_hits:
        max_severity = max(rule_hits, key=lambda h: SEVERITY_WEIGHTS.get(h["severity"], 0.0))["severity"]
        # We want the score to quickly approach 1.0 with severe hits. 
        # A single CRITICAL hit (weight 1.0) should yield a rule_score of 1.0.
        rule_score = min(
            1.0,
            sum(SEVERITY_WEIGHTS.get(h["severity"], 0.0) for h in rule_hits)
        )

    result = {
        "rule_hits": rule_hits,
        "max_severity": max_severity,
        "rule_score": rule_score,
        "compliance_summary": _compliance_summary(rule_hits),
    }
    logger.debug(f"Evaluated session {session.get('session_id')}: {len(rule_hits)} hits, max_severity={max_severity}, score={rule_score:.3f}")
    return result
