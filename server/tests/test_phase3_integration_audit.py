"""Phase 3 E2E integration tests: email verification, password reset, multi-device, system health, backup."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from app.models.indexes import ensure_indexes
from app.models.student import find_student_by_user_id
from app.services.device_service import set_device_active_status
from app.services.email_service import create_auth_token
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.student_service import register_student
from app.services.timetable_service import add_timetable_entry, create_timetable
from app.services.user_service import create_user, initialize_initial_users
from scripts.backup_db import create_backup, restore_backup


def _login(client, email: str, password: str):
    return client.post(
        "/login",
        json={"email": email, "password": password},
        follow_redirects=False,
    )


def test_email_verification_and_password_reset_flows(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    initialize_initial_users(db=db_or_skip)

    student, _, _ = register_student(
        full_name="Email Verify Student",
        enrollment_number="0801CS221200",
        email="verifystudent@college.edu",
        branch="CSE",
        section="A",
        os_platform="windows",
        consent_accepted=True,
        db=db_or_skip,
    )
    # Welcome + admin alert emails queued in email_logs.
    assert db_or_skip["email_logs"].count_documents({"recipient": "verifystudent@college.edu", "category": "student_welcome"}) == 1

    # Verify email via single-use token.
    v_tok = create_auth_token(
        purpose="email_verify",
        user_id=student["user_id"],
        email="verifystudent@college.edu",
        db=db_or_skip,
    )
    ok_verify = client.get(f"/verify-email?token={v_tok}")
    assert ok_verify.status_code == 200
    assert find_student_by_user_id(student["user_id"], db=db_or_skip).get("email_verified") is True

    # Reusing the same token must fail.
    reuse_verify = client.get(f"/verify-email?token={v_tok}")
    assert reuse_verify.status_code == 400

    # Password reset flow.
    user = create_user(
        email="resetuser@campus.local",
        name="Reset User",
        role="faculty",
        password="OldStrongPass!2026",
    )
    r_tok = create_auth_token(
        purpose="password_reset",
        user_id=str(user["_id"]),
        email="resetuser@campus.local",
        db=db_or_skip,
    )
    reset_resp = client.post(
        "/reset-password",
        data={
            "token": r_tok,
            "new_password": "NewStrongPass!2026",
            "confirm_password": "NewStrongPass!2026",
        },
    )
    assert reset_resp.status_code == 200
    assert b"Password updated successfully" in reset_resp.data

    # Old password fails, new password succeeds, and confirmation email was logged.
    assert _login(client, "resetuser@campus.local", "OldStrongPass!2026").status_code == 401
    assert _login(client, "resetuser@campus.local", "NewStrongPass!2026").status_code == 200
    assert db_or_skip["email_logs"].count_documents({"recipient": "resetuser@campus.local", "category": "password_changed"}) == 1


def test_multiple_computers_isolation_and_revocation(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    initialize_initial_users(db=db_or_skip)
    sa = create_user(
        email="multisa@campus.local",
        name="Multi SA",
        role="super_admin",
        password="MultiSaStrong!2026",
    )

    devices = []
    for idx in range(1, 4):
        st, _, tok = register_student(
            full_name=f"Student {idx}",
            enrollment_number=f"0801CS22130{idx}",
            email=f"student{idx}@college.edu",
            branch="CSE",
            section="A",
            os_platform="windows",
            consent_accepted=True,
            db=db_or_skip,
        )
        enr = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": tok, "hostname": f"LAB-PC-{idx}", "os_platform": "windows"},
        )
        assert enr.status_code == 201
        d = enr.get_json()
        devices.append((st, d["device_id"], d["api_key"]))

    # All 3 devices have unique IDs and distinct API keys.
    assert len({d[1] for d in devices}) == 3
    assert len({d[2] for d in devices}) == 3

    # All 3 authenticate successfully.
    for _, dev_id, api_key in devices:
        hb = client.post(
            "/api/agent/heartbeat",
            headers={"X-Device-Id": dev_id, "X-Api-Key": api_key},
            json={"hostname": "LAB-PC", "ip_address": "127.0.0.1", "username": "stu", "agent_version": "0.2.0"},
        )
        assert hb.status_code == 200

    # Revoke Device 1; Devices 2 and 3 must keep working.
    set_device_active_status(devices[0][1], active=False, actor_user=sa)
    assert client.post(
        "/api/agent/heartbeat",
        headers={"X-Device-Id": devices[0][1], "X-Api-Key": devices[0][2]},
        json={"hostname": "LAB-PC-1", "ip_address": "127.0.0.1", "username": "stu", "agent_version": "0.2.0"},
    ).status_code == 401

    for _, dev_id, api_key in devices[1:]:
        assert client.post(
            "/api/agent/heartbeat",
            headers={"X-Device-Id": dev_id, "X-Api-Key": api_key},
            json={"hostname": "LAB-PC", "ip_address": "127.0.0.1", "username": "stu", "agent_version": "0.2.0"},
        ).status_code == 200


def test_timetable_approval_notifies_faculty_and_system_health_and_backup(client, db_or_skip, tmp_path: Path):
    ensure_indexes(db=db_or_skip)
    sa = create_user(
        email="healthsa@campus.local",
        name="Health SA",
        role="super_admin",
        password="HealthSaStrong!2026",
    )
    fac_user = create_user(
        email="facnotify@campus.local",
        name="Fac Notify",
        role="faculty",
        password="FacNotifyStrong!2026",
    )
    _login(client, "facnotify@campus.local", "FacNotifyStrong!2026")
    assert client.get("/admin/system-health").status_code == 403

    _login(client, "healthsa@campus.local", "HealthSaStrong!2026")
    health = client.get("/admin/system-health")
    assert health.status_code == 200
    assert b"Flask Backend" in health.data
    assert b"MongoDB" in health.data
    assert b"AI Provider" in health.data
    assert b"Windows Agent" in health.data

    # Mock SMTP connection test.
    with patch("app.services.email_service.smtplib.SMTP") as mock_smtp:
        mock_srv = MagicMock()
        mock_smtp.return_value.__enter__.return_value = mock_srv
        with patch("app.services.email_service.is_smtp_configured", return_value=True):
            smtp_resp = client.post("/notifications/test-connection", follow_redirects=True)
            assert smtp_resp.status_code == 200
            assert b"SMTP connection" in smtp_resp.data

    # Timetable approval sends notification to assigned faculty.
    create_lab(name="LAB-TT", building="Main", room="101", actor_user=sa)
    fac = create_faculty(
        name="Fac Notify",
        email="facnotify@campus.local",
        department="CSE",
        actor_user=sa,
    )
    create_subject(code="CS301", name="Cybersecurity", subject_type="practical", actor_user=sa)
    today = datetime.now(timezone.utc).date()
    tt = create_timetable(
        branch="CSE",
        section="A",
        academic_term="2026-EVEN",
        effective_from=today.isoformat(),
        effective_to=(today + timedelta(days=30)).isoformat(),
        actor_user=sa,
    )
    add_timetable_entry(
        timetable_id=str(tt["_id"]),
        day_of_week=0,
        start_time="09:00",
        end_time="10:00",
        subject_code="CS301",
        faculty_id=str(fac["_id"]),
        session_type="practical",
        lab_code="LAB-TT",
        actor_user=sa,
    )
    app_resp = client.post(f"/timetables/{tt['_id']}/approve", follow_redirects=True)
    assert app_resp.status_code == 200
    assert db_or_skip["email_logs"].count_documents({"recipient": "facnotify@campus.local", "category": "timetable_confirmed"}) == 1

    # Portable backup & restore roundtrip.
    archive = create_backup(output_dir=tmp_path)
    assert archive.is_file()
    restored = restore_backup(archive, confirm_db_name=db_or_skip.name)
    assert restored["users"] >= 2
