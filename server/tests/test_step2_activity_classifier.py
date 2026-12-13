"""Step 2 Tests: Multi-model comparison, calibration, held-out evaluation, and Unknown gating."""

from __future__ import annotations

from app.ai.activity_classifier import predict_activity_with_threshold, train_and_select_classifier
from app.ai.dataset import generate_bootstrap_dataset


def test_step2_classifier_comparison_calibration_and_unknown_gating(tmp_path) -> None:
    records = generate_bootstrap_dataset(seed=42)
    res = train_and_select_classifier(
        records,
        split_strategy="device_group",
        confidence_threshold=0.60,
        artifact_dir=tmp_path,
    )
    families = {row["family"] for row in res["validation_comparison"]}
    assert families == {"LogisticRegression", "LinearSVC_Calibrated", "RandomForest", "HistGradientBoosting"}
    assert res["test_macro_f1"] >= 0.70

    # Clear gaming sample should classify as Gaming above threshold
    gaming_pred = predict_activity_with_threshold(
        res["model"],
        {
            "app_exe": "chrome.exe",
            "domain": "poki.com",
            "window_category_hint": "browser_game",
            "lab_id": "LAB-1",
            "session_context": "scheduled_lab",
            "hour_of_day": 14,
            "day_of_week": 2,
            "duration": 120,
            "domain_freq_device": 3,
            "app_freq_device": 4,
            "app_switch_count": 2,
        },
        confidence_threshold=0.60,
    )
    assert gaming_pred["predicted_label"] == "Gaming"
    assert gaming_pred["confidence"] >= 0.60

    # High threshold (0.999) must gate uncertain prediction to "Unknown"
    gated = predict_activity_with_threshold(
        res["model"],
        {
            "app_exe": "custom_unknown_tool.exe",
            "domain": "unseen-random-site-999.example",
            "window_category_hint": "",
            "lab_id": "LAB-1",
            "session_context": "open_lab",
            "hour_of_day": 11,
            "day_of_week": 1,
            "duration": 20,
            "domain_freq_device": 1,
            "app_freq_device": 1,
            "app_switch_count": 1,
        },
        confidence_threshold=0.999,
    )
    assert gated["predicted_label"] == "Unknown"
    assert gated["gated_to_unknown"] is True
