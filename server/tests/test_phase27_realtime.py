"""Phase 27 tests: immediate real-time detection, harmless/ambiguous gating, dedupe, non-blocking LLM."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time

from app.services.detection_service import (
    add_restricted_domain,
    process_activity_batch,
    update_detection_settings,
)


def test_immediate_detection_and_harmless_vs_ambiguous_gating(db_or_skip, monkeypatch):
    """Qualifying event creates incident immediately; harmless stays safe; ambiguous goes to needs_review."""
    add_restricted_domain("restricted-p27.example.com", "game", db=db_or_skip)
    t0 = datetime(2026, 12, 11, 9, 0, 0, tzinfo=timezone.utc)

    # 1. Harmless activity -> 0 incidents
    monkeypatch.setattr(
        "app.ai.title_analyzer.predict_sample",
        lambda text, confidence_threshold=0.65: {
            "model_available": True,
            "label": "safe",
            "confidence": 0.95,
            "needs_review": False,
        },
    )
    harmless = {
        "device_id": "SCS-P27-01",
        "lab_code": "LAB1",
        "branch": "CSE",
        "section": "A",
        "timestamp": t0,
        "app_name": "code.exe",
        "window_title": "app.py - Visual Studio Code",
        "domain": None,
        "registrable_domain": None,
        "interval_seconds": 10,
        "idempotency_key": "p27-safe-1",
    }
    assert process_activity_batch([harmless], db=db_or_skip) == []

    # 2. Ambiguous search query without restricted domain -> needs_review, 0 incidents
    monkeypatch.setattr(
        "app.ai.title_analyzer.predict_sample",
        lambda text, confidence_threshold=0.65: {
            "model_available": True,
            "label": "game",
            "confidence": 0.70,
            "needs_review": False,
        },
    )
    ambiguous = {
        "device_id": "SCS-P27-01",
        "lab_code": "LAB1",
        "branch": "CSE",
        "section": "A",
        "timestamp": t0 + timedelta(seconds=10),
        "app_name": "chrome.exe",
        "window_title": "online games - Google Search - Google Chrome",
        "domain": None,
        "registrable_domain": None,
        "interval_seconds": 10,
        "idempotency_key": "p27-ambig-1",
    }
    assert process_activity_batch([ambiguous], db=db_or_skip) == []
    assert db_or_skip["ai_review_queue"].count_documents({"device_id": "SCS-P27-01", "status": "needs_review"}) == 1

    # 3. Qualifying restricted domain -> immediate incident + event_id dedupe + cooldown
    qualifying = {
        "device_id": "SCS-P27-01",
        "lab_code": "LAB1",
        "branch": "CSE",
        "section": "A",
        "timestamp": t0 + timedelta(seconds=20),
        "app_name": "chrome.exe",
        "window_title": "Play - Chrome",
        "domain": "restricted-p27.example.com",
        "registrable_domain": "restricted-p27.example.com",
        "interval_seconds": 10,
        "idempotency_key": "p27-hit-1",
    }
    created = process_activity_batch([qualifying], db=db_or_skip)
    assert len(created) == 1
    assert process_activity_batch([qualifying], db=db_or_skip) == []  # duplicate event_id
    followup = {**qualifying, "timestamp": t0 + timedelta(seconds=30), "idempotency_key": "p27-hit-2"}
    assert process_activity_batch([followup], db=db_or_skip) == []  # cooldown
    assert db_or_skip["incidents"].count_documents({"device_id": "SCS-P27-01"}) == 1


def test_unavailable_external_llm_never_delays_immediate_detection(db_or_skip, monkeypatch):
    """Even if an external LLM provider hangs or fails, immediate detection finishes without delay."""
    add_restricted_domain("malicious-p27.example.com", "malicious", db=db_or_skip)
    update_detection_settings({"llm_provider": "groq", "auto_close_tabs_enabled": False}, db=db_or_skip)

    def _slow_failing_llm(**kwargs):
        time.sleep(2.0)
        return None

    monkeypatch.setattr("app.ai.orchestrator.explain_incident_optional", _slow_failing_llm)
    t0 = datetime(2026, 12, 11, 22, 0, 0, tzinfo=timezone.utc)  # off-hours + malicious -> risk >= 60
    sample = {
        "device_id": "SCS-P27-02",
        "lab_code": "LAB1",
        "branch": "CSE",
        "section": "A",
        "timestamp": t0,
        "app_name": "chrome.exe",
        "window_title": "Bad Site",
        "domain": "malicious-p27.example.com",
        "registrable_domain": "malicious-p27.example.com",
        "interval_seconds": 10,
        "idempotency_key": "p27-llm-1",
    }
    start = time.perf_counter()
    created = process_activity_batch([sample], db=db_or_skip)
    elapsed = time.perf_counter() - start
    assert len(created) == 1
    assert elapsed < 1.5  # Must not block on the 2.0s LLM call!
