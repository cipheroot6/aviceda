"""Risk aggregator — combines deterministic rule score and CNN anomaly score.

Formula (plan.md §4.4):
    risk_score = (rule_score * 0.60) + (cnn_score * 0.40)
    SAFE     -> risk_score < 0.35
    WARN     -> 0.35 <= risk_score < 0.70
    CRITICAL -> risk_score >= 0.70

Stub only — implemented in Phase 4.
"""

SAFE, WARN, CRITICAL = "SAFE", "WARN", "CRITICAL"

RULE_WEIGHT = 0.60
CNN_WEIGHT = 0.40
