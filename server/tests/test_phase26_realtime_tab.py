"""Phase 26 tests: real-time AI detection (no 2-min wait), title classification, close_tab, FP review."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time
from unittest.mock import MagicMock

from app.ai.title_analyzer import analyze_title_and_domain, normalize_window_title
from app.services.agent_service import record_command_result
from app.services.detection_service import (
    add_restricted_domain,
    process_activity_batch,
    update_detection_settings,
)
from app.services.device_service import register_device
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.timetable_service import add_timetable_entry, approve_timetable, create_timetable
from app.services.user_service import create_user

_PW = "Phase26!RealTime2026"


def test_title_normalization_educational_safe_and_ambiguous_search(monkeypatch):
    """Browser suffixes are stripped; ambiguous search-only titles go to needs_review."""
    assert normalize_window_title("online games - Google Search - Google Chrome") == "online games"
    assert normalize_window_title("Python programming documentation - Microsoft Edge") == "Python programming documentation"

    # Mock classifier to return 'game' at 0.72 on search query without domain -> must be needs_review!
    monkeypatch.setattr(
        "app.ai.title_analyzer.predict_sample",
        lambda text, confidence_threshold=0.65: {
            "model_available": True,
            "label": "game",
            "confidence": 0.72,
            "needs_review": False,
        },
    )
    ambig = analyze_title_and_domain(
        app_name="chrome.exe",
        window_title="online games - Google Search - Google Chrome",
        domain=None,
        confidence_threshold=0.65,
    )
    assert ambig["needs_review"] is True

    # Educational search with safe prediction -> safe, not needs_review
    monkeypatch.setattr(
        "app.ai.title_analyzer.predict_sample",
        lambda text, confidence_threshold=0.65: {
            "model_available": True,
            "label": "safe",
            "confidence": 0.94,
            "needs_review": False,
        },
    )
    safe = analyze_title_and_domain(
        app_name="chrome.exe",
        window_title="Python programming documentation - Google Chrome",
        domain="docs.python.org",
        confidence_threshold=0.65,
    )
    assert safe["label"] == "safe" and safe["needs_review"] is False


def test_immediate_detection_auto_close_tab_faculty_email_and_fp_review(app, client, db_or_skip, monkeypatch):
    """Single restricted domain sample creates incident immediately, queues close_tab, notifies faculty, and supports FP exception."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr("smtplib.SMTP", MagicMock())

    admin = create_user(email="p26_admin@college.edu", name="P26 Admin", role="super_admin", password=_PW)
    fac_u = create_user(email="p26_fac@college.edu", name="P26 Faculty", role="faculty", password=_PW)
    fac = create_faculty(
        name="P26 Faculty", email="p26_fac@college.edu", department="CSE",
        user_id=str(fac_u["_id"]), actor_user=admin, db=db_or_skip,
    )
    create_subject(code="CS926", name="AI Lab", subject_type="practical", actor_user=admin, db=db_or_skip)
    lab = create_lab(name="P26 Lab", building="B1", room="501", actor_user=admin)
    dev, _ = register_device(hostname="P26-PC1", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin)
    add_restricted_domain("poki.com", "game", db=db_or_skip)

    tt = create_timetable(
        branch="CSE", section="A", academic_term="2026-P26",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=3,
        start_time="10:00", end_time="12:00", subject_code="CS926",
        faculty_id=str(fac["_id"]), session_type="practical",
        lab_code=lab["lab_code"], actor_user=admin, db=db_or_skip,
    )
    approve_timetable(str(tt["_id"]), actor_user=admin, db=db_or_skip)

    t0 = datetime(2026, 12, 10, 5, 0, 0, tzinfo=timezone.utc)  # 10:30 IST Thursday
    sample = {
        "device_id": dev["device_id"],
        "lab_code": lab["lab_code"],
        "branch": "CSE",
        "section": "A",
        "timestamp": t0,
        "app_name": "chrome.exe",
        "window_title": "Free Online Games - Poki - Google Chrome",
        "domain": "poki.com",
        "registrable_domain": "poki.com",
        "interval_seconds": 10,
        "idempotency_key": "p26-evt-1",
    }

    t_start = time.perf_counter()
    created = process_activity_batch([sample], db=db_or_skip)
    latency_ms = (time.perf_counter() - t_start) * 1000.0
    assert latency_ms >= 0.0
    assert len(created) == 1
    inc = created[0]
    assert inc["auto_response_status"] == "queued"
    assert inc["auto_command_id"] is not None
    assert inc["assigned_to_email"] == "p26_fac@college.edu"
    assert db_or_skip["email_logs"].find_one({"incident_id": inc["_id"]}) is not None

    # Simulate extension reporting close_tab confirmation via Agent API result
    ok_res = record_command_result(
        dev["device_id"],
        inc["auto_command_id"],
        {"status": "done", "detail": "Closed 1 matching tab(s) for poki.com by college lab policy."},
    )
    assert ok_res is True
    updated_inc = db_or_skip["incidents"].find_one({"_id": inc["_id"]})
    assert updated_inc["auto_response_status"] == "closed"
    assert "Closed 1 matching tab" in updated_inc["tab_close_result"]

    # Duplicate event_id and cooldown suppress duplicates
    assert len(process_activity_batch([sample], db=db_or_skip)) == 0
    sample2 = {**sample, "timestamp": t0 + timedelta(seconds=10), "idempotency_key": "p26-evt-2"}
    assert len(process_activity_batch([sample2], db=db_or_skip)) == 0

    # Admin False Positive + Domain Exception + Training Sample workflow
    html = client.get("/login").get_data(as_text=True)
    tok = html.split('name="csrf_token" value="')[1].split('"')[0]
    client.post("/login", data={"email": "p26_admin@college.edu", "password": _PW, "csrf_token": tok})
    fp_tok = client.get(f"/incidents/{inc['_id']}").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    fp_resp = client.post(
        f"/incidents/{inc['_id']}/false-positive-exception",
        data={"resolution_notes": "Approved game dev class", "csrf_token": fp_tok},
        follow_redirects=True,
    )
    assert fp_resp.status_code == 200
    assert db_or_skip["incidents"].find_one({"_id": inc["_id"]})["status"] == "false_positive"
    assert db_or_skip["lab_whitelists"].find_one({"lab_code": lab["lab_code"], "value": "poki.com"}) is not None
    assert db_or_skip["training_samples"].find_one({"label": "safe"}) is not None

    # Settings toggle: disable auto_close_tabs_enabled
    update_detection_settings({"auto_close_tabs_enabled": False}, db=db_or_skip)
    add_restricted_domain("anothergame.com", "game", db=db_or_skip)
    sample3 = {
        **sample,
        "domain": "anothergame.com",
        "registrable_domain": "anothergame.com",
        "timestamp": t0 + timedelta(minutes=20),
        "idempotency_key": "p26-evt-3",
    }
    created3 = process_activity_batch([sample3], db=db_or_skip)
    assert len(created3) == 1
    assert created3[0]["auto_response_status"] == "not_triggered"
