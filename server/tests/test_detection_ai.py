"""Phase 8 tests: two-minute rule, whitelists, rule-before-AI, risk scoring, classifier & anomaly."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pytest

from app.ai.anomaly import evaluate_device_anomaly
from app.ai.classifier import predict_sample, rollback_classifier, train_classifier
from app.services.detection_service import (
    add_lab_whitelist,
    add_restricted_app,
    add_restricted_domain,
    compute_risk_score,
    evaluate_sample,
    get_detection_settings,
    process_activity_batch,
)


def _sample(ts: datetime, app: str = "valorant.exe", title: str = "Match", domain: str | None = None, interval: int = 10):
    return {
        "device_id": "SCS-TEST01",
        "lab_code": "LAB1",
        "branch": "CSE",
        "section": "A",
        "timestamp": ts,
        "app_name": app,
        "window_title": title,
        "domain": domain,
        "registrable_domain": domain,
        "interval_seconds": interval,
    }


def test_two_minute_rule_thresholds_gap_and_cooldown(db_or_skip):
    """150s continuous game -> 1 incident; 100s -> 0; >30s gap resets; cooldown suppresses duplicates."""
    add_restricted_app("valorant.exe", "game", db=db_or_skip)
    t0 = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)

    # 100 seconds (10 * 10s) -> 0 incidents.
    batch_100 = [_sample(t0 + timedelta(seconds=i * 10)) for i in range(10)]
    inc_100 = process_activity_batch(batch_100, db=db_or_skip)
    assert len(inc_100) == 0

    # Gap of 45s (> 30s) resets streak; another 50s -> still 0 incidents.
    t_gap = t0 + timedelta(seconds=90 + 45)
    batch_after_gap = [_sample(t_gap + timedelta(seconds=i * 10)) for i in range(5)]
    inc_gap = process_activity_batch(batch_after_gap, db=db_or_skip)
    assert len(inc_gap) == 0

    # New continuous 150s (15 * 10s) -> exactly 1 incident, and further samples attach to it.
    t_cont = t_gap + timedelta(seconds=120)
    batch_150 = [_sample(t_cont + timedelta(seconds=i * 10)) for i in range(15)]
    inc_150 = process_activity_batch(batch_150, db=db_or_skip)
    assert len(inc_150) == 1
    assert db_or_skip["incidents"].count_documents({"device_id": "SCS-TEST01"}) == 1
    stored_inc = db_or_skip["incidents"].find_one({"device_id": "SCS-TEST01"})
    assert stored_inc["sample_count"] == 4  # 12th sample creates (count=1), 13th/14th/15th attach.


def test_out_of_order_batch_and_whitelist_behavior(db_or_skip):
    """Out-of-order samples are sorted chronologically; whitelisted items never trigger incidents."""
    add_restricted_domain("twitch.tv", "game", db=db_or_skip)
    t0 = datetime(2026, 12, 10, 11, 0, 0, tzinfo=timezone.utc)

    # Out-of-order 130s batch (reversed order).
    batch = [_sample(t0 + timedelta(seconds=i * 10), app="chrome.exe", domain="twitch.tv") for i in range(12, -1, -1)]
    incs = process_activity_batch(batch, db=db_or_skip)
    assert len(incs) == 1

    # Whitelisted domain in LAB1 produces 0 incidents on a fresh device.
    add_lab_whitelist("LAB1", "domain", "youtube.com", subject="NPTEL", db=db_or_skip)
    add_restricted_domain("youtube.com", "entertainment", db=db_or_skip)
    wl_batch = [
        {**_sample(t0 + timedelta(seconds=i * 10), app="chrome.exe", domain="youtube.com"), "device_id": "SCS-TEST02"}
        for i in range(15)
    ]
    assert len(process_activity_batch(wl_batch, db=db_or_skip)) == 0


def test_rules_always_run_before_ai(db_or_skip, monkeypatch):
    """Deterministic rules decide matching samples without invoking AI."""
    add_restricted_app("steam.exe", "game", db=db_or_skip)
    called = {"ai": False}

    def _fail_if_called(*args, **kwargs):
        called["ai"] = True
        return {"model_available": True, "label": "safe", "confidence": 0.99, "needs_review": False}

    monkeypatch.setattr("app.services.detection_service.predict_sample", _fail_if_called)
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    res = evaluate_sample(_sample(t0, app="steam.exe"), db=db_or_skip, cfg=get_detection_settings(db_or_skip))
    assert res["restricted"] is True
    assert res["source"] == "rule"
    assert called["ai"] is False


def test_risk_score_bounds_and_factors():
    """Risk score stays within [0, 100] and includes readable factor descriptions."""
    score, factors = compute_risk_score(
        category="malicious",
        accumulated_seconds=300,
        prior_incidents_24h=5,
        off_hours=True,
        practical_session=True,
        anomaly_flagged=True,
    )
    assert 0 <= score <= 100
    assert score == 100
    assert len(factors) == 6


def test_anomaly_insufficient_data():
    """IsolationForest does nothing when fewer than 20 samples are provided."""
    t0 = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
    small = [_sample(t0 + timedelta(seconds=i * 10)) for i in range(10)]
    res = evaluate_device_anomaly(small)
    assert res["anomaly"] is False
    assert res["reason"] == "insufficient_data"


def test_classifier_train_predict_needs_review_and_rollback(tmp_path):
    """Classifier trains on seed CSV, predicts, flags low confidence, and rolls back."""
    model_dir = tmp_path / "models"
    report_path = tmp_path / "MODEL_REPORT.md"

    m1 = train_classifier(model_dir=model_dir, report_path=report_path)
    assert m1["total_samples"] >= 300
    assert report_path.exists()

    # Confident prediction on clear game text.
    pred_game = predict_sample("valorant.exe | VALORANT - Competitive Match | playvalorant.com", model_dir=model_dir)
    assert pred_game["model_available"] is True
    assert pred_game["label"] == "game"

    # Impossible threshold (0.9999) forces needs_review flag.
    low_conf = predict_sample("notepad.exe | notes.txt", confidence_threshold=0.9999, model_dir=model_dir)
    assert low_conf["needs_review"] is True

    # Train a second version, then verify rollback succeeds.
    train_classifier(model_dir=model_dir, report_path=report_path)
    assert rollback_classifier(model_dir=model_dir) is True
