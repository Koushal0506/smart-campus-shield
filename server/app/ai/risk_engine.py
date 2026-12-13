"""Step 5: Transparent 0-100 Risk Engine with per-factor explanations.

Separates calibrated ML confidence, policy matches, anomaly score,
and confirmed incident risk into distinct, auditable fields.
"""

from __future__ import annotations

from typing import Any

_CLASS_BASE_POINTS: dict[str, int] = {
    "Educational": 0,
    "Programming": 0,
    "Research": 0,
    "General Browsing": 0,
    "Unknown": 5,
    "Entertainment": 12,
    "Gaming": 22,
    "Restricted": 30,
    "Suspicious": 35,
}


def risk_level_from_score(score: int) -> str:
    """Map 0-100 risk score into exact band: Low (0-24), Moderate (25-49), High (50-74), Critical (75-100)."""
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Moderate"
    return "Low"


def calculate_transparent_risk(
    *,
    predicted_class: str,
    calibrated_confidence: float,
    policy_match: bool,
    matched_rule: str | None = None,
    anomaly_score: float = 0.0,
    repeat_count: int = 1,
    duration_seconds: int = 10,
    prior_verified_incidents: int = 0,
) -> dict[str, Any]:
    """Compute a deterministic, explainable 0-100 risk score with per-factor breakdown."""
    conf = max(0.0, min(1.0, float(calibrated_confidence)))
    anom = max(0.0, min(1.0, float(anomaly_score)))
    repeats = max(1, int(repeat_count))
    dur = max(1, int(duration_seconds))
    priors = max(0, int(prior_verified_incidents))

    factors: list[dict[str, Any]] = []
    total = 0

    # 1. Predicted class weighted by calibrated confidence
    base_cls = _CLASS_BASE_POINTS.get(predicted_class, 5)
    cls_points = int(round(base_cls * (0.5 + 0.5 * conf))) if base_cls > 0 else 0
    if cls_points > 0:
        total += cls_points
        factors.append(
            {
                "factor": "predicted_class_and_confidence",
                "points": cls_points,
                "detail": f"Class '{predicted_class}' (base {base_cls}) weighted by calibrated confidence {conf:.2f}.",
            }
        )

    # 2. Deterministic institutional policy match
    if policy_match:
        pol_pts = 25
        total += pol_pts
        factors.append(
            {
                "factor": "policy_match",
                "points": pol_pts,
                "detail": f"Matched institutional policy rule '{matched_rule or 'restricted_policy'}'.",
            }
        )

    # 3. Behavioral anomaly score (Step 3)
    if anom >= 0.5:
        anom_pts = min(15, int(round((anom - 0.5) * 30)))
        if anom_pts > 0:
            total += anom_pts
            factors.append(
                {
                    "factor": "behavioral_anomaly",
                    "points": anom_pts,
                    "detail": f"Lab-baseline anomaly score {anom:.2f} (requires human verification).",
                }
            )

    # 4. Repeat count in session (only applies when activity is non-benign or policy-matched)
    is_non_benign = policy_match or base_cls > 0
    if is_non_benign and repeats > 1:
        rep_pts = min(15, (repeats - 1) * 3)
        total += rep_pts
        factors.append(
            {
                "factor": "repeat_count",
                "points": rep_pts,
                "detail": f"Repeated {repeats} times in current session.",
            }
        )

    # 5. Sustained duration (only applies when activity is non-benign or policy-matched)
    if is_non_benign and dur >= 120:
        dur_pts = min(15, 5 + (dur // 300) * 5)
        total += dur_pts
        factors.append(
            {
                "factor": "duration",
                "points": dur_pts,
                "detail": f"Sustained activity duration ({dur}s).",
            }
        )

    # 6. Prior human-verified incidents (never unverified AI guesses)
    if priors > 0:
        prior_pts = min(15, priors * 5)
        total += prior_pts
        factors.append(
            {
                "factor": "prior_verified_incidents",
                "points": prior_pts,
                "detail": f"{priors} prior human-verified incident(s) on record.",
            }
        )

    risk_score = max(0, min(100, total))
    level = risk_level_from_score(risk_score)
    return {
        "risk_score": risk_score,
        "risk_level": level,
        "confidence": round(conf, 4),
        "predicted_class": predicted_class,
        "policy_match": bool(policy_match),
        "factors": factors,
        "requires_human_verification": risk_score >= 50 or (not policy_match and risk_score >= 25),
    }
