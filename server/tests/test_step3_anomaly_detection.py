"""Step 3 Tests: Per-lab anomaly detection comparison, scoring, and factor attribution."""

from __future__ import annotations

from app.ai.anomaly_detector import compare_and_train_lab_anomalies, score_window_against_lab_baseline
from app.ai.dataset import generate_bootstrap_dataset


def test_step3_anomaly_comparison_and_factor_attribution(tmp_path) -> None:
    records = generate_bootstrap_dataset(seed=42)
    res = compare_and_train_lab_anomalies(records, window_size=5, artifact_dir=tmp_path)

    models = {row["model"] for row in res["model_comparison"]}
    assert models == {"IsolationForest", "LocalOutlierFactor", "OneClassSVM"}
    assert len(res["labs_modeled"]) >= 1

    # Score an unusual off-hours burst window against LAB-1 baseline
    unusual_window = [
        {
            "app_exe": "powershell.exe",
            "hour_of_day": 23,
            "session_context": "off_hours",
            "duration": 5,
            "verified_label": "Suspicious",
        },
        {
            "app_exe": "nmap.exe",
            "hour_of_day": 23,
            "session_context": "off_hours",
            "duration": 5,
            "verified_label": "Suspicious",
        },
        {
            "app_exe": "tor.exe",
            "hour_of_day": 23,
            "session_context": "off_hours",
            "duration": 5,
            "verified_label": "Restricted",
        },
    ]
    scored = score_window_against_lab_baseline(res, lab_id="LAB-1", window=unusual_window, top_k=3)
    assert 0.0 <= scored["anomaly_score"] <= 1.0
    assert len(scored["top_contributing_factors"]) == 3
    assert "anomaly does not equal misconduct" in scored["anomaly_note"].lower()
