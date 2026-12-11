"""Phase 9 E2E automated tests: multi-agent AI pipeline, detection, faculty mapping, and Gmail SMTP."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
import uuid

from app.models.indexes import ensure_indexes
from app.services.detection_service import (
    enrich_incident_ai_explanation,
    process_activity_batch,
    seed_restricted_rules,
)
from app.services.device_service import register_device
from app.services.email_service import process_email_job, queue_incident_notification
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.student_service import register_student
from app.services.timetable_service import add_timetable_entry, approve_timetable, create_timetable
from app.services.user_service import create_user


def _login(client, email: str, password: str):
    return client.post(
        "/login",
        json={"email": email, "password": password},
        follow_redirects=False,
    )


def test_e2e_restricted_activity_multiagent_faculty_email_and_dashboard(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    seed_restricted_rules(db=db_or_skip)

    sa = create_user(
        email="e2esa@campus.local",
        name="E2E Super Admin",
        role="super_admin",
        password="E2eSaStrong!2026",
    )
    fac_user = create_user(
        email="cs3faculty@test.invalid",
        name="Prof. CS3 Test",
        role="faculty",
        password="Cs3FacultyStrong!2026",
    )
    lab = create_lab(name="LAB-4", building="CSE Block", room="401", actor_user=sa)
    fac = create_faculty(
        name="Prof. CS3 Test",
        email="cs3faculty@test.invalid",
        department="CSE",
        user_id=str(fac_user["_id"]),
        actor_user=sa,
        db=db_or_skip,
    )
    create_subject(code="CS506", name="Python Lab", subject_type="practical", actor_user=sa, db=db_or_skip)

    # Create approved timetable covering current UTC day & hour so faculty mapping resolves cleanly.
    now = datetime.now(timezone.utc)
    today = now.date()
    tt = create_timetable(
        branch="CSE",
        section="A",
        academic_term="2026-TEST",
        effective_from=(today - timedelta(days=1)).isoformat(),
        effective_to=(today + timedelta(days=30)).isoformat(),
        actor_user=sa,
        db=db_or_skip,
    )
    # Use local college timezone day/time matching timetable_service.
    from app.services.timetable_service import get_college_timezone

    local_now = now.astimezone(get_college_timezone())
    s_time = (local_now - timedelta(minutes=15)).strftime("%H:%M")
    e_time = (local_now + timedelta(minutes=30)).strftime("%H:%M")
    if e_time <= s_time:
        s_time, e_time = "00:00", "23:59"
    add_timetable_entry(
        timetable_id=str(tt["_id"]),
        day_of_week=local_now.weekday(),
        start_time=s_time,
        end_time=e_time,
        subject_code="CS506",
        faculty_id=str(fac["_id"]),
        session_type="practical",
        lab_code=lab["lab_code"],
        actor_user=sa,
        db=db_or_skip,
    )
    approve_timetable(str(tt["_id"]), actor_user=sa, db=db_or_skip)

    # Register fictional student + device linked to student.
    student, _, enroll_tok = register_student(
        full_name="Fictional Student",
        enrollment_number="0801CS239999",
        email="fictional.student@test.invalid",
        branch="CSE",
        section="A",
        os_platform="windows",
        consent_accepted=True,
        db=db_or_skip,
    )
    enr = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": enroll_tok, "hostname": "LAB4-TEST-PC", "lab_code": lab["lab_code"]},
    )
    assert enr.status_code == 201
    dev_id = enr.get_json()["device_id"]
    api_key = enr.get_json()["api_key"]

    # 1. Normal activity must NOT create an incident or notification.
    normal_resp = client.post(
        "/api/agent/activity",
        headers={"X-Device-Id": dev_id, "X-Api-Key": api_key},
        json={
            "samples": [
                {
                    "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "app_name": "code.exe",
                    "window_title": "lab1.py - Visual Studio Code",
                    "interval_seconds": 10,
                }
            ]
        },
    )
    assert normal_resp.status_code == 200
    assert db_or_skip["incidents"].count_documents({"device_id": dev_id}) == 0

    # 2. Unknown device must be rejected (401).
    assert (
        client.post(
            "/api/agent/activity",
            headers={"X-Device-Id": "SCS-UNKNOWN", "X-Api-Key": "invalid-key"},
            json={"samples": []},
        ).status_code
        == 401
    )

    # 3. Controlled restricted gaming activity submitted via real /api/agent/activity endpoint.
    idem_key = uuid.uuid4().hex
    with patch("app.routes.agent_api.enqueue_detection_batch") as mock_enq:
        act_resp = client.post(
            "/api/agent/activity",
            headers={"X-Device-Id": dev_id, "X-Api-Key": api_key},
            json={
                "samples": [
                    {
                        "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "app_name": "chrome.exe",
                        "window_title": "Poki - Free Online Games",
                        "domain": "poki.com",
                        "url": "https://poki.com/en/g/subway-surfers",
                        "interval_seconds": 10,
                    }
                ]
            },
        )
        assert act_resp.status_code == 200
        assert mock_enq.called

    stored_samples = list(db_or_skip["activity"].find({"device_id": dev_id, "domain": "poki.com"}))
    assert len(stored_samples) == 1

    # Run detection synchronously (same function called by background worker) with mocked SMTP.
    with patch("app.services.email_service.is_smtp_configured", return_value=True):
        with patch("app.services.email_service.send_smtp_message") as mock_send:
            incidents = process_activity_batch(stored_samples, db=db_or_skip)
            assert len(incidents) == 1
            inc = incidents[0]
            assert inc["student_user_id"] == student["user_id"]
            assert inc["student_name"] == "Fictional Student"
            assert inc["assigned_to_email"] == "cs3faculty@test.invalid"
            assert inc["category"] == "game"

            # Verify email job created with exact Gmail format and deliver synchronously.
            email_job = db_or_skip["email_logs"].find_one({"incident_id": inc["_id"]})
            assert email_job is not None
            assert email_job["subject"] == "Smart Campus Shield AI – Restricted Activity Alert"
            assert student["user_id"] in email_job["text_body"]
            assert "Fictional Student" in email_job["text_body"]
            assert "poki.com" in email_job["text_body"]

            outcome = process_email_job(email_job["_id"], db=db_or_skip)
            assert outcome == "sent"
            assert mock_send.called

            # Duplicate event / repeated event within cooldown must NOT create duplicate incident or email.
            dup_incidents = process_activity_batch(stored_samples, db=db_or_skip)
            assert len(dup_incidents) == 0
            assert db_or_skip["email_logs"].count_documents({"incident_id": inc["_id"]}) == 1

    # 4. AI API failure fallback must never crash incident enrichment.
    broken_orch = MagicMock()
    broken_orch.dispatch.side_effect = RuntimeError("Simulated LLM timeout")
    fallback_res = enrich_incident_ai_explanation(
        inc,
        llm_provider="gemini",
        fallback_provider="groq",
        db=db_or_skip,
        orchestrator=broken_orch,
    )
    assert fallback_res["ai_explanation_status"] in {"fallback", "failed"}

    # 5. Admin & Faculty dashboards display the incident and AI telemetry.
    _login(client, "e2esa@campus.local", "E2eSaStrong!2026")
    adm = client.get("/admin/dashboard")
    assert adm.status_code == 200
    assert b"Multi-Agent AI" in adm.data

    _login(client, "cs3faculty@test.invalid", "Cs3FacultyStrong!2026")
    fac_dash = client.get("/faculty/dashboard")
    assert fac_dash.status_code == 200
    assert dev_id.encode() in fac_dash.data


def test_smtp_retry_and_missing_faculty_mapping_warning(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    sa = create_user(
        email="retrysa@campus.local",
        name="Retry SA",
        role="super_admin",
        password="RetrySaStrong!2026",
    )
    lab = create_lab(name="LAB-UNMAPPED", building="Annex", room="99", actor_user=sa)
    dev, _ = register_device(
        hostname="UNMAPPED-PC",
        lab_code=lab["lab_code"],
        branch="ECE",
        section="A",
        actor_user=sa,
    )

    # Missing faculty mapping -> pending_faculty_mapping recorded & admin warning shown.
    inc_id = db_or_skip["incidents"].insert_one(
        {
            "device_id": dev["device_id"],
            "lab_code": lab["lab_code"],
            "branch": "ECE",
            "section": "A",
            "category": "game",
            "severity": "high",
            "risk_score": 80,
            "status": "open",
            "assigned_to_email": "",
            "created_at": datetime.now(timezone.utc),
        }
    ).inserted_id
    inc = db_or_skip["incidents"].find_one({"_id": inc_id})
    queue_incident_notification(inc, db=db_or_skip, async_send=False)
    assert db_or_skip["email_logs"].count_documents({"incident_id": inc_id, "status": "pending_faculty_mapping"}) == 1

    _login(client, "retrysa@campus.local", "RetrySaStrong!2026")
    dash = client.get("/admin/dashboard")
    assert dash.status_code == 200
    assert b"Faculty Mapping Missing" in dash.data

    # SMTP failure triggers retry ('pending' on attempt 1, then 'sent' on attempt 2).
    inc_id2 = db_or_skip["incidents"].insert_one(
        {
            "device_id": dev["device_id"],
            "lab_code": lab["lab_code"],
            "branch": "ECE",
            "section": "A",
            "category": "proxy_vpn",
            "severity": "critical",
            "risk_score": 95,
            "status": "open",
            "assigned_to_email": "retryfac@test.invalid",
            "created_at": datetime.now(timezone.utc),
        }
    ).inserted_id
    inc2 = db_or_skip["incidents"].find_one({"_id": inc_id2})
    with patch("app.services.email_service.is_smtp_configured", return_value=True):
        job_id = queue_incident_notification(inc2, db=db_or_skip, async_send=False)
        with patch("app.services.email_service.send_smtp_message", side_effect=RuntimeError("SMTP Auth Timeout")):
            assert process_email_job(job_id, db=db_or_skip) == "pending"
        with patch("app.services.email_service.send_smtp_message"):
            assert process_email_job(job_id, db=db_or_skip) == "sent"
