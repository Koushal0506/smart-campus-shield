"""Step 5 Tests: Transparent 0-100 Risk Engine bands, separate confidence, and per-factor explanations."""

from __future__ import annotations

from app.ai.risk_engine import calculate_transparent_risk, risk_level_from_score


def test_risk_bands_and_separate_confidence_storage() -> None:
    assert risk_level_from_score(0) == "Low"
    assert risk_level_from_score(24) == "Low"
    assert risk_level_from_score(25) == "Moderate"
    assert risk_level_from_score(49) == "Moderate"
    assert risk_level_from_score(50) == "High"
    assert risk_level_from_score(74) == "High"
    assert risk_level_from_score(75) == "Critical"
    assert risk_level_from_score(100) == "Critical"

    # Low risk: Educational activity
    low = calculate_transparent_risk(
        predicted_class="Educational",
        calibrated_confidence=0.95,
        policy_match=False,
        anomaly_score=0.1,
        repeat_count=1,
        duration_seconds=300,
        prior_verified_incidents=0,
    )
    assert low["risk_score"] == 0
    assert low["risk_level"] == "Low"
    assert low["confidence"] == 0.95
    assert low["factors"] == []

    # Critical risk: Policy-matched Gaming + repeats + duration + anomaly + prior verified
    crit = calculate_transparent_risk(
        predicted_class="Gaming",
        calibrated_confidence=0.92,
        policy_match=True,
        matched_rule="domain:poki.com",
        anomaly_score=0.85,
        repeat_count=4,
        duration_seconds=600,
        prior_verified_incidents=2,
    )
    assert 75 <= crit["risk_score"] <= 100
    assert crit["risk_level"] == "Critical"
    assert crit["confidence"] == 0.92
    assert crit["requires_human_verification"] is True
    factor_names = {f["factor"] for f in crit["factors"]}
    assert {
        "predicted_class_and_confidence",
        "policy_match",
        "behavioral_anomaly",
        "repeat_count",
        "duration",
        "prior_verified_incidents",
    }.issubset(factor_names)
