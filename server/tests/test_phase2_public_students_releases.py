"""Phase 2 tests: public description portal, student registration service, SC_ENROLL_*, and admin views."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.models.indexes import ensure_indexes
from app.models.student import (
    ENROLL_TOKEN_PREFIX,
    find_student_by_user_id,
    list_enrollment_credentials,
)
from app.security.validators import ValidationError
from app.services.release_service import sync_local_releases
from app.services.student_service import register_student
from app.services.user_service import create_user, initialize_initial_users


def _login(client, email: str, password: str):
    return client.post(
        "/login",
        json={"email": email, "password": password},
        follow_redirects=False,
    )


def test_public_pages_accessible_without_login(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    sync_local_releases(db=db_or_skip)

    for path in ("/", "/privacy", "/terms", "/login"):
        resp = client.get(path)
        assert resp.status_code == 200

    # Public /register and /download were removed per project requirements.
    assert client.get("/register").status_code == 404
    assert client.get("/download/REL-TEST-0000").status_code == 404

    landing = client.get("/")
    assert b"Smart Campus Shield AI" in landing.data
    assert b"Admin / Staff Login" in landing.data


def test_student_registration_id_sequence_and_duplicate_protection(db_or_skip):
    ensure_indexes(db=db_or_skip)
    initialize_initial_users(db=db_or_skip)

    # Missing consent must be rejected.
    try:
        register_student(
            full_name="Riya Sharma",
            enrollment_number="0801CS221001",
            email="riya@college.edu",
            branch="CSE",
            section="CS-1",
            os_platform="windows",
            consent_accepted=False,
            db=db_or_skip,
        )
        assert False, "Expected ValidationError"
    except ValidationError:
        pass

    # Valid registration allocates SCU-0007 and one-time SC_ENROLL_* token.
    st1, _, tok1 = register_student(
        full_name="Riya Sharma",
        enrollment_number="0801CS221001",
        email="riya@college.edu",
        branch="CSE",
        section="CS-1",
        os_platform="windows",
        consent_accepted=True,
        db=db_or_skip,
    )
    assert st1["user_id"] == "SCU-0007"
    assert tok1.startswith(ENROLL_TOKEN_PREFIX)

    student = find_student_by_user_id("SCU-0007", db=db_or_skip)
    assert student is not None
    assert student["enrollment_number"] == "0801CS221001"
    assert student["os_platform"] == "windows"
    assert student["verification_status"] == "pending_admin_approval"

    # Only hash is stored in enrollment_credentials.
    raw_cred = db_or_skip["enrollment_credentials"].find_one({"user_id": "SCU-0007"})
    assert raw_cred is not None
    assert "key_hash" in raw_cred
    assert "raw_token" not in raw_cred

    # Duplicate enrollment number rejected without wasting SCU-0008.
    try:
        register_student(
            full_name="Riya Clone",
            enrollment_number="0801CS221001",
            email="riya2@college.edu",
            branch="CSE",
            section="CS-1",
            os_platform="linux",
            consent_accepted=True,
            db=db_or_skip,
        )
        assert False, "Expected duplicate ValidationError"
    except ValidationError:
        pass

    # Next valid student receives SCU-0008.
    st2, _, _ = register_student(
        full_name="Arjun Verma",
        enrollment_number="0801CS221002",
        email="arjun@college.edu",
        branch="IT",
        section="A",
        os_platform="linux",
        consent_accepted=True,
        db=db_or_skip,
    )
    assert st2["user_id"] == "SCU-0008"


def test_enrollment_credential_device_registration_expiry_and_revocation(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    initialize_initial_users(db=db_or_skip)

    student, cred, raw_token = register_student(
        full_name="Dev Student",
        enrollment_number="0801CS221099",
        email="devstudent@college.edu",
        branch="CSE",
        section="A",
        os_platform="windows",
        consent_accepted=True,
        db=db_or_skip,
    )
    assert raw_token.startswith(ENROLL_TOKEN_PREFIX)

    # First device enrollment.
    e1 = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": raw_token, "hostname": "STUDENT-PC-1", "os_platform": "windows"},
    )
    assert e1.status_code == 201
    d1 = e1.get_json()
    assert d1["ok"] is True
    assert d1["user_id"] == student["user_id"]

    # Enrolled device can immediately send authenticated heartbeats.
    hb = client.post(
        "/api/agent/heartbeat",
        headers={"X-Device-Id": d1["device_id"], "X-Api-Key": d1["api_key"]},
        json={"hostname": "STUDENT-PC-1", "ip_address": "127.0.0.1", "username": "dev", "agent_version": "0.2.0"},
    )
    assert hb.status_code == 200

    # Second device enrollment gets a distinct device_id.
    e2 = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": raw_token, "hostname": "STUDENT-PC-2", "os_platform": "linux"},
    )
    assert e2.status_code == 201
    d2 = e2.get_json()
    assert d2["device_id"] != d1["device_id"]

    updated_student = find_student_by_user_id(student["user_id"], db=db_or_skip)
    assert set(updated_student["device_ids"]) == {d1["device_id"], d2["device_id"]}
    assert updated_student["enrollment_status"] == "enrolled"

    # Expired credential is rejected.
    db_or_skip["enrollment_credentials"].update_one(
        {"credential_id": cred["credential_id"]},
        {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)}},
    )
    expired = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": raw_token, "hostname": "STUDENT-PC-3"},
    )
    assert expired.status_code == 401


def test_releases_sync_and_admin_student_management(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    releases = sync_local_releases(db=db_or_skip)
    assert len(releases) >= 1

    student, cred, raw_token = register_student(
        full_name="Managed Student",
        enrollment_number="0801IT221010",
        email="managed@college.edu",
        branch="IT",
        section="B",
        os_platform="linux",
        consent_accepted=True,
        db=db_or_skip,
    )

    assert client.get("/admin/students").status_code == 302
    create_user(
        email="fac@campus.local",
        name="Faculty",
        role="faculty",
        password="FacultyStrong!2026",
    )
    _login(client, "fac@campus.local", "FacultyStrong!2026")
    assert client.get("/admin/students").status_code == 403

    create_user(
        email="sa2@campus.local",
        name="Super Admin",
        role="super_admin",
        password="SuperStrong!2026",
    )
    _login(client, "sa2@campus.local", "SuperStrong!2026")

    page = client.get(f"/admin/students?q={student['user_id']}&branch=IT")
    assert page.status_code == 200
    assert b"Managed Student" in page.data

    client.post(
        f"/admin/students/{student['user_id']}/verify",
        data={"verification_status": "verified"},
    )
    assert find_student_by_user_id(student["user_id"], db=db_or_skip)["verification_status"] == "verified"

    client.post(
        f"/admin/students/credentials/{cred['credential_id']}/revoke",
    )
    creds = list_enrollment_credentials(user_id=student["user_id"], db=db_or_skip)
    assert creds[0]["is_active"] is False
    assert client.post(
        "/api/agent/enroll",
        json={"enrollment_token": raw_token, "hostname": "BLOCKED-PC"},
    ).status_code == 401
