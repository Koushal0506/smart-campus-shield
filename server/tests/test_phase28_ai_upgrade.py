"""Phase 28 tests: TF-IDF model_version, IsolationForest burst/outside-schedule features, FP prevention."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.ai.anomaly import evaluate_device_anomaly, extract_session_features
from app.ai.classifier import predict_sample, train_classifier
from app.ai.title_analyzer import analyze_title_and_domain


def test_classifier_returns_model_version_and_classifies_safe_vs_suspicious(tmp_path):
    """Trained TF-IDF + LogisticRegression returns model_version and separates safe vs suspicious."""
    metrics = train_classifier(
        model_dir=tmp_path / "models",
        report_path=tmp_path / "MODEL_REPORT.md",
    )
    safe_res = predict_sample(
        "code.exe | main.py - Visual Studio Code | github.com",
        model_dir=tmp_path / "models",
    )
    assert safe_res["model_available"] is True
    assert safe_res["model_version"] == metrics["version"]
    assert safe_res["label"] == "safe"

    game_res = predict_sample(
        "valorant.exe | VALORANT | playvalorant.com",
        model_dir=tmp_path / "models",
    )
    assert game_res["model_available"] is True
    assert game_res["model_version"] == metrics["version"]
    assert game_res["label"] == "game"


def test_isolation_forest_burst_and_outside_schedule_features():
    """IsolationForest computes burst_rate & outside_schedule_ratio, and refuses < 20 samples."""
    t0 = datetime(2026, 12, 11, 20, 0, 0, tzinfo=timezone.utc)
    short_samples = [
        {"app_name": "code.exe", "timestamp": t0 + timedelta(seconds=i * 10), "interval_seconds": 10}
        for i in range(10)
    ]
    res_short = evaluate_device_anomaly(short_samples)
    assert res_short["anomaly"] is False and res_short["reason"] == "insufficient_data"

    feats = extract_session_features(
        short_samples,
        outside_schedule_fn=lambda s: True,
    )
    assert feats["burst_rate"] > 0.0
    assert feats["outside_schedule_ratio"] == 1.0

    # 25 samples with a sudden high-switch burst at the end -> evaluated cleanly
    many = [
        {
            "app_name": "code.exe" if i < 20 else f"app{i}.exe",
            "timestamp": t0 + timedelta(seconds=i * 10),
            "interval_seconds": 10 if i < 20 else 2,
        }
        for i in range(25)
    ]
    res_eval = evaluate_device_anomaly(many, outside_schedule_fn=lambda s: True)
    assert res_eval["reason"] == "evaluated"
    assert "burst_rate" in res_eval["features"]
    assert "outside_schedule_ratio" in res_eval["features"]


def test_search_title_alone_never_auto_flagged_as_incident(monkeypatch):
    """'online games - Google Search - Google Chrome' without domain must be marked needs_review."""
    monkeypatch.setattr(
        "app.ai.title_analyzer.predict_sample",
        lambda text, confidence_threshold=0.65: {
            "model_available": True,
            "model_version": "v_test",
            "label": "game",
            "confidence": 0.88,
            "needs_review": False,
        },
    )
    res = analyze_title_and_domain(
        app_name="chrome.exe",
        window_title="online games - Google Search - Google Chrome",
        domain=None,
        confidence_threshold=0.65,
    )
    assert res["needs_review"] is True
    assert res["model_version"] == "v_test"
