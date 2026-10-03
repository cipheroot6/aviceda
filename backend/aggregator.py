"""Risk aggregator — combines rule score, IKE anomaly score, and ESP penalty.

Formula (plan_rust.md §4.6):
    risk_score  = (rule_score * 0.55) + (ike_anomaly * 0.35) + (esp_penalty * 0.10)
    SAFE     -> risk_score < 0.35
    WARN     -> 0.35 <= risk_score < 0.70
    CRITICAL -> risk_score >= 0.70

    ai_confidence = mean(Model_A.confidence, Model_B.confidence)
"""

from __future__ import annotations

from logger import setup_logger
logger = setup_logger(__name__)


from dataclasses import dataclass

SAFE, WARN, CRITICAL = "SAFE", "WARN", "CRITICAL"

RULE_WEIGHT = 0.55
IKE_ANOMALY_WEIGHT = 0.35
ESP_PENALTY_WEIGHT = 0.10

SAFE_THRESHOLD = 0.35
CRITICAL_THRESHOLD = 0.70

# ESP traffic-type penalty table (plan_rust.md §4.6).
ESP_PENALTY_TABLE: dict[str, float] = {
    "WebBrowsing": 0.00,
    "Email": 0.00,
    "WhatsApp": 0.10,
    "VoIP": 0.20,
    "VideoStream": 0.20,
    "ICMP": 0.80,
}

DEFAULT_ESP_PENALTY = 0.00


@dataclass(frozen=True, slots=True)
class RiskResult:
    """Aggregated risk assessment for a single session."""

    risk_score: float
    verdict: str
    ai_confidence: float
    rule_score: float
    ike_anomaly: float
    esp_penalty: float


def esp_penalty_for(traffic_type: str | None) -> float:
    """Return the ESP penalty for a traffic type, defaulting to 0.00."""
    if traffic_type is None:
        return DEFAULT_ESP_PENALTY
    return ESP_PENALTY_TABLE.get(traffic_type, DEFAULT_ESP_PENALTY)


def verdict_for(risk_score: float) -> str:
    """Map a risk score to a verdict using the plan thresholds."""
    if risk_score < SAFE_THRESHOLD:
        return SAFE
    if risk_score < CRITICAL_THRESHOLD:
        return WARN
    return CRITICAL


def aggregate(
    rule_score: float,
    ike_anomaly: float,
    esp_penalty: float | None = None,
    traffic_type: str | None = None,
    model_a_confidence: float = 0.0,
    model_b_confidence: float = 0.0,
) -> RiskResult:
    """Compute the aggregated risk score and verdict for a session.

    ``esp_penalty`` may be passed directly, or derived from ``traffic_type``
    via :func:`esp_penalty_for` when omitted.
    """
    if esp_penalty is None:
        esp_penalty = esp_penalty_for(traffic_type)

    risk_score = (
        (rule_score * RULE_WEIGHT)
        + (ike_anomaly * IKE_ANOMALY_WEIGHT)
        + (esp_penalty * ESP_PENALTY_WEIGHT)
    )
    ai_confidence = (model_a_confidence + model_b_confidence) / 2.0

    result = RiskResult(
        risk_score=risk_score,
        verdict=verdict_for(risk_score),
        ai_confidence=ai_confidence,
        rule_score=rule_score,
        ike_anomaly=ike_anomaly,
        esp_penalty=esp_penalty,
    )
    logger.debug(
        f"Aggregated risk: score={result.risk_score:.3f}, verdict={result.verdict} "
        f"(rule={rule_score:.3f}, anomaly={ike_anomaly:.3f}, esp={esp_penalty:.3f})"
    )
    return result
