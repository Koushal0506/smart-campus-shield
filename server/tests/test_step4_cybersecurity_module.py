"""Step 4 Tests: Separate Cybersecurity Module & UNSW-NB15/CICIDS2017 scope boundaries."""

from __future__ import annotations

from app.ai.cybersecurity_module import (
    RESEARCH_BASELINES,
    EndpointCybersecurityDetector,
    generate_synthetic_cyber_telemetry,
)


def test_step4_cybersecurity_detector_and_research_scope() -> None:
    # Verify research baselines explicitly state they cannot classify gaming/educational behavior
    assert RESEARCH_BASELINES["UNSW-NB15"]["can_classify_gaming_or_educational"] is False
    assert RESEARCH_BASELINES["CICIDS2017"]["can_classify_gaming_or_educational"] is False

    telemetry = generate_synthetic_cyber_telemetry(n_samples=240, seed=42)
    assert all(r["source"] == "synthetic" for r in telemetry)

    det = EndpointCybersecurityDetector()
    metrics = det.fit_and_evaluate(telemetry)
    assert metrics["macro_f1"] >= 0.85
    assert metrics["roc_auc"] >= 0.90

    threat = det.predict(
        {
            "app_exe": "nmap.exe",
            "tamper_flags": ["extension_inactive"],
            "burst_rate_per_min": 14.0,
            "unique_domains_per_min": 8.0,
            "hour_of_day": 22,
            "duration": 15,
        }
    )
    assert threat["cyber_threat_detected"] is True
    assert threat["requires_human_verification"] is True

    normal = det.predict(
        {
            "app_exe": "code.exe",
            "tamper_flags": [],
            "burst_rate_per_min": 1.0,
            "unique_domains_per_min": 1.0,
            "hour_of_day": 11,
            "duration": 180,
        }
    )
    assert normal["cyber_threat_detected"] is False
    assert normal["threat_type"] == "normal_telemetry"
