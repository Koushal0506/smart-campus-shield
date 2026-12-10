"""Phase 15 tests: 10 reports, CSV neutralization, ReportLab PDF, security headers, retention, full E2E."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import time
from unittest.mock import MagicMock
import pytest

from app.services.command_service import issue_command
from app.services.detection_service import add_restricted_app, process_activity_batch
from app.services.device_service import register_device
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.report_service import REPORT_TYPE_KEYS, build_report_pdf, generate_report_data, sanitize_csv_cell
from app.services.retention_service import cleanup_orphaned_uploads
from app.services.timetable_service import add_timetable_entry, approve_timetable, create_timetable, get_college_timezone
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def test_csv_formula_neutralization_and_pdf_generation(db_or_skip):
    """CSV cells starting with =, +, -, @ are neutralized; PDF renders valid %PDF- bytes."""
    assert sanitize_csv_cell("=CMD('calc')") == "'=CMD('calc')"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert sanitize_csv_cell("normal_text") == "normal_text"

    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    for rtype in REPORT_TYPE_KEYS:
        rep = generate_report_data(report_type=rtype, user=admin, db=db_or_skip)
        assert rep["report_type"] == rtype
        pdf_bytes = build_report_pdf(rep)
        assert pdf_bytes.startswith(b"%PDF-")


def test_security_headers_and_retention_cleanup(client, db_or_skip, tmp_path):
    """Verify CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and upload cleanup."""
    resp = client.get("/api/health")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in (resp.headers.get("Content-Security-Policy") or "")

    # Retention cleanup removes unreferenced old files but keeps referenced files.
    old_orphan = tmp_path / "orphan.png"
    old_ref = tmp_path / "referenced.png"
    old_orphan.write_bytes(b"123")
    old_ref.write_bytes(b"456")
    old_ts = (datetime.now(timezone.utc) - timedelta(days=100)).timestamp()
    os.utime(old_orphan, (old_ts, old_ts))
    os.utime(old_ref, (old_ts, old_ts))
    db_or_skip["ocr_jobs"].insert_one({"stored_filename": "referenced.png"})

    removed = cleanup_orphaned_uploads(tmp_path, max_age_days=90, db=db_or_skip)
    assert removed == 1
    assert not old_orphan.exists()
    assert old_ref.exists()


def test_full_end_to_end_workflow(app, client, db_or_skip, monkeypatch):
    """Full workflow: register -> heartbeat -> 150s activity -> incident -> faculty -> mocked email -> command -> result."""
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_USER", "shield@college.edu")
    monkeypatch.setenv("SMTP_PASSWORD", "app-pass-1234-5678")
    monkeypatch.setenv("SMTP_FROM", "shield@college.edu")
    monkeypatch.setitem(app.config, "SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setitem(app.config, "SMTP_USER", "shield@college.edu")
    monkeypatch.setitem(app.config, "SMTP_PASSWORD", "app-pass-1234-5678")
    monkeypatch.setitem(app.config, "SMTP_FROM", "shield@college.edu")
    monkeypatch.setattr("smtplib.SMTP", MagicMock())

    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    fac_u = create_user(email="fac@college.edu", name="Prof E2E", role="faculty", password=_PW)
    fac = create_faculty(
        name="Prof E2E", email="fac@college.edu", department="CSE",
        user_id=str(fac_u["_id"]), actor_user=admin, db=db_or_skip,
    )
    create_subject(code="CS801", name="Project", subject_type="practical", actor_user=admin, db=db_or_skip)
    lab = create_lab(name="E2E Lab", building="B1", room="101", actor_user=admin)
    dev, raw_key = register_device(
        hostname="E2E-PC1", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    add_restricted_app("valorant.exe", "game", db=db_or_skip)

    # Approved timetable covering a deterministic 10:00-12:00 IST Thursday slot.
    tt = create_timetable(
        branch="CSE", section="A", academic_term="2026-S1",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=3,  # Thursday (2026-12-10)
        start_time="10:00", end_time="12:00", subject_code="CS801",
        faculty_id=str(fac["_id"]), session_type="practical",
        lab_code=lab["lab_code"], actor_user=admin, db=db_or_skip,
    )
    approve_timetable(str(tt["_id"]), actor_user=admin, db=db_or_skip)

    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

    # 1. Heartbeat.
    hb = client.post(
        "/api/agent/heartbeat",
        json={"hostname": "E2E-PC1", "ip_address": "192.168.1.99", "username": "stu1", "agent_version": "1.0.0"},
        headers=headers,
    )
    assert hb.status_code == 200

    # 2. 150-second continuous game activity (15 x 10s) at 10:30 IST (05:00 UTC) on 2026-12-10.
    t0 = datetime(2026, 12, 10, 5, 0, 0, tzinfo=timezone.utc)
    samples = [
        {
            "timestamp": (t0 + timedelta(seconds=i * 10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "app_name": "valorant.exe",
            "window_title": "VALORANT",
            "domain": None,
            "url": None,
            "interval_seconds": 10,
        }
        for i in range(15)
    ]
    act = client.post("/api/agent/activity", json={"samples": samples}, headers=headers)
    assert act.status_code == 200
    assert act.get_json()["accepted"] == 15

    # Detection runs in a background thread on /api/agent/activity; wait briefly or invoke synchronously if pending.
    inc = None
    for _ in range(20):
        inc = db_or_skip["incidents"].find_one({"device_id": dev["device_id"]})
        if inc:
            break
        time.sleep(0.1)
    if inc is None:
        stored_samples = list(db_or_skip["activity"].find({"device_id": dev["device_id"]}))
        created = process_activity_batch(stored_samples, db=db_or_skip)
        assert len(created) == 1
        inc = created[0]
    assert inc["assignment_source"] == "faculty"
    assert inc["assigned_to_email"] == "fac@college.edu"
    # Verify mocked email was logged/processed for the incident.
    assert db_or_skip["email_logs"].find_one({"incident_id": inc["_id"]}) is not None

    # 3. Issue command & poll/report result via Contract v2.
    cmd = issue_command(
        device_id=dev["device_id"], command_type="warn",
        raw_params={"message": "Close VALORANT"}, incident_id=inc["_id"],
        actor_user=admin, db=db_or_skip,
    )
    poll = client.get("/api/agent/commands", headers=headers)
    assert poll.status_code == 200
    assert poll.get_json()["commands"][0]["command_id"] == cmd["command_id"]

    res = client.post(
        f"/api/agent/commands/{cmd['command_id']}/result",
        json={"status": "done", "detail": "Warning shown"},
        headers=headers,
    )
    assert res.status_code == 200

    # 4. Verify reports export works for admin.
    _login(client, "admin@college.edu")
    assert client.get("/reports?type=daily").status_code == 200
    csv_resp = client.get("/reports/export/csv?type=daily")
    assert csv_resp.status_code == 200
    assert dev["device_id"].encode("utf-8") in csv_resp.data
    pdf_resp = client.get("/reports/export/pdf?type=daily")
    assert pdf_resp.status_code == 200
    assert pdf_resp.data.startswith(b"%PDF-")
