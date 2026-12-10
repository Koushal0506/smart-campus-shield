"""Phase 12 tests: SMTP sending, retries, not-configured, dedup, rate limit, escaping, recovery."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock
from bson import ObjectId
import pytest

from app.services.email_service import (
    build_incident_email_bodies,
    process_email_job,
    queue_incident_notification,
    recover_pending_email_jobs,
)
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _sample_incident(email: str = "faculty@college.edu") -> dict:
    return {
        "_id": ObjectId(),
        "device_id": "SCS-EM01",
        "lab_code": "LAB1",
        "branch": "CSE",
        "section": "A",
        "category": "game",
        "sample_count": 12,
        "risk_score": 55,
        "started_at": datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc),
        "assigned_to_email": email,
        "assignment_source": "faculty",
    }


def _configure_smtp(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USER", "shield@college.edu")
    monkeypatch.setenv("SMTP_PASSWORD", "app-pass-1234-5678")
    monkeypatch.setenv("SMTP_FROM", "shield@college.edu")


def test_template_escaping_and_privacy():
    """HTML email escapes dynamic fields and omits personal window titles/URLs."""
    inc = _sample_incident()
    inc["device_id"] = "<script>alert(1)</script>"
    inc["window_title"] = "Private Student Email Subject"
    _, text_body, html_body = build_incident_email_bodies(inc)
    assert "<script>" not in html_body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_body
    assert "Private Student Email Subject" not in text_body
    assert "Private Student Email Subject" not in html_body


def test_smtp_not_configured_skips_cleanly_and_shows_dashboard_warning(client, db_or_skip, monkeypatch):
    """When SMTP is unconfigured, notifications are skipped:smtp_not_configured and dashboard warns."""
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    inc = _sample_incident()
    job_id = queue_incident_notification(inc, db=db_or_skip, async_send=False)
    assert job_id is not None
    job = db_or_skip["email_logs"].find_one({"_id": job_id})
    assert job["status"] == "skipped:smtp_not_configured"

    create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    client.post("/login", data={"email": "admin@college.edu", "password": _PW})
    dash = client.get("/admin/dashboard")
    assert b"SMTP Not Configured" in dash.data


def test_smtp_send_retry_backoff_and_duplicate_prevention(app, db_or_skip, monkeypatch):
    """Test mocked SMTP success, 3-attempt failure retry, and duplicate prevention."""
    _configure_smtp(monkeypatch)
    monkeypatch.setitem(app.config, "SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setitem(app.config, "SMTP_USER", "shield@college.edu")
    monkeypatch.setitem(app.config, "SMTP_PASSWORD", "app-pass-1234-5678")
    monkeypatch.setitem(app.config, "SMTP_FROM", "shield@college.edu")

    mock_smtp = MagicMock()
    monkeypatch.setattr("smtplib.SMTP", mock_smtp)

    with app.app_context():
        inc = _sample_incident()
        job_id = queue_incident_notification(inc, db=db_or_skip, async_send=False)
        assert job_id is not None
        # Duplicate for same incident + recipient is prevented.
        assert queue_incident_notification(inc, db=db_or_skip, async_send=False) is None

        status = process_email_job(job_id, db=db_or_skip)
        assert status == "sent"
        assert db_or_skip["email_logs"].find_one({"_id": job_id})["attempts"] == 1

        # Simulate 3 consecutive SMTP failures -> pending -> pending -> failed.
        mock_smtp.return_value.__enter__.return_value.send_message.side_effect = OSError("Relay timeout")
        inc2 = _sample_incident("other@college.edu")
        job2 = queue_incident_notification(inc2, db=db_or_skip, async_send=False)
        assert process_email_job(job2, db=db_or_skip) == "pending"
        assert process_email_job(job2, db=db_or_skip) == "pending"
        assert process_email_job(job2, db=db_or_skip) == "failed"
        doc2 = db_or_skip["email_logs"].find_one({"_id": job2})
        assert doc2["attempts"] == 3
        assert "Relay timeout" in doc2["error_summary"]


def test_rate_limit_restart_recovery_and_resend_permissions(app, client, db_or_skip, monkeypatch):
    """Test hourly per-recipient limit, recovery of interrupted sending jobs, and RBAC."""
    _configure_smtp(monkeypatch)
    monkeypatch.setitem(app.config, "SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setitem(app.config, "SMTP_USER", "shield@college.edu")
    monkeypatch.setitem(app.config, "SMTP_PASSWORD", "app-pass-1234-5678")
    monkeypatch.setitem(app.config, "SMTP_FROM", "shield@college.edu")
    monkeypatch.setitem(app.config, "EMAIL_MAX_PER_RECIPIENT_PER_HOUR", 2)
    monkeypatch.setattr("smtplib.SMTP", MagicMock())

    with app.app_context():
        for _ in range(2):
            j = queue_incident_notification(_sample_incident("limit@college.edu"), db=db_or_skip, async_send=False)
            assert process_email_job(j, db=db_or_skip) == "sent"

        j_limited = queue_incident_notification(_sample_incident("limit@college.edu"), db=db_or_skip, async_send=False)
        assert db_or_skip["email_logs"].find_one({"_id": j_limited})["status"] == "skipped_rate_limit"

        # Simulate interrupted 'sending' job left by crash/restart.
        j_rec = queue_incident_notification(_sample_incident("recover@college.edu"), db=db_or_skip, async_send=False)
        db_or_skip["email_logs"].update_one({"_id": j_rec}, {"$set": {"status": "sending"}})
        recovered_count = recover_pending_email_jobs(db=db_or_skip, async_send=False)
        assert recovered_count == 1
        assert db_or_skip["email_logs"].find_one({"_id": j_rec})["status"] == "sent"

    # Faculty gets 403 on /notifications; admin can view and resend.
    create_user(email="fac@college.edu", name="Fac", role="faculty", password=_PW)
    create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    client.post("/login", data={"email": "fac@college.edu", "password": _PW})
    assert client.get("/notifications").status_code == 403
    client.post("/logout")

    client.post("/login", data={"email": "admin@college.edu", "password": _PW})
    assert client.get("/notifications").status_code == 200
