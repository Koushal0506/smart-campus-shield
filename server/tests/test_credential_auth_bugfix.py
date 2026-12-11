"""Controlled credential authentication test suite covering all 8 required scenarios."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.models.api_credential import create_api_credential, revoke_api_credential
from app.models.indexes import ensure_indexes
from app.models.student import revoke_enrollment_credential
from app.services.device_service import set_device_active_status
from app.services.student_service import register_student
from app.services.user_service import create_user


def test_all_eight_credential_auth_scenarios(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    sa = create_user(
        email="credadmin@campus.local",
        name="Cred Admin",
        role="super_admin",
        password="CredAdminStrong!2026",
    )
    student, cred, raw_enroll = register_student(
        full_name="Cred Student",
        enrollment_number="0801CS221555",
        email="credstudent@college.edu",
        branch="CSE",
        section="CS-3",
        os_platform="windows",
        consent_accepted=True,
        db=db_or_skip,
    )

    # 1. Valid enrollment credential (even with leading/trailing whitespace from copy-paste)
    ok_enr = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": f"  {raw_enroll} \n", "hostname": "WIN-LAB-1", "os_platform": "windows"},
    )
    assert ok_enr.status_code == 201
    d1 = ok_enr.get_json()
    assert d1["ok"] is True

    # 2. Invalid enrollment credential
    bad_enr = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": "SC_ENROLL_00000000000000000000000000000000", "hostname": "WIN-LAB-2"},
    )
    assert bad_enr.status_code == 401

    # 3. Incorrectly formatted credential
    fmt_enr = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": "BAD_FORMAT_KEY", "hostname": "WIN-LAB-3"},
    )
    assert fmt_enr.status_code == 401

    # 4. Already-used (exhausted) enrollment credential (consume remaining 2 uses, then 4th fails)
    for idx in (2, 3):
        r = client.post(
            "/api/agent/enroll",
            json={"enrollment_token": raw_enroll, "hostname": f"WIN-LAB-{idx}"},
        )
        assert r.status_code == 201
    exhausted = client.post(
        "/api/agent/enroll",
        json={"enrollment_token": raw_enroll, "hostname": "WIN-LAB-4"},
    )
    assert exhausted.status_code == 401

    # 5. Expired enrollment credential
    _, cred_exp, tok_exp = register_student(
        full_name="Exp Student",
        enrollment_number="0801CS221556",
        email="expstudent@college.edu",
        branch="CSE",
        section="CS-3",
        os_platform="windows",
        consent_accepted=True,
        db=db_or_skip,
    )
    db_or_skip["enrollment_credentials"].update_one(
        {"credential_id": cred_exp["credential_id"]},
        {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(minutes=5)}},
    )
    assert client.post(
        "/api/agent/enroll",
        json={"enrollment_token": tok_exp, "hostname": "WIN-EXP"},
    ).status_code == 401

    # 6. Revoked enrollment credential
    _, cred_rev, tok_rev = register_student(
        full_name="Rev Student",
        enrollment_number="0801CS221557",
        email="revstudent@college.edu",
        branch="CSE",
        section="CS-3",
        os_platform="windows",
        consent_accepted=True,
        db=db_or_skip,
    )
    revoke_enrollment_credential(cred_rev["credential_id"], revoked_by=str(sa["_id"]), db=db_or_skip)
    assert client.post(
        "/api/agent/enroll",
        json={"enrollment_token": tok_rev, "hostname": "WIN-REV"},
    ).status_code == 401

    # 7. Valid device credential & valid SC_API_* credential (with whitespace)
    hb_ok = client.post(
        "/api/agent/heartbeat",
        headers={"X-Device-Id": d1["device_id"], "X-Api-Key": d1["api_key"]},
        json={"hostname": "WIN-LAB-1", "ip_address": "127.0.0.1", "username": "stu", "agent_version": "0.2.0"},
    )
    assert hb_ok.status_code == 200

    api_cred, raw_api = create_api_credential(user_id=sa["user_id"], label="Auth Check", db=db_or_skip)
    assert client.get("/api/v1/whoami", headers={"Authorization": f"Bearer  {raw_api} "}).status_code == 200

    # 8. Revoked device credential & revoked SC_API_* credential
    set_device_active_status(d1["device_id"], active=False, actor_user=sa)
    hb_rev = client.post(
        "/api/agent/heartbeat",
        headers={"X-Device-Id": d1["device_id"], "X-Api-Key": d1["api_key"]},
        json={"hostname": "WIN-LAB-1", "ip_address": "127.0.0.1", "username": "stu", "agent_version": "0.2.0"},
    )
    assert hb_rev.status_code == 401

    revoke_api_credential(api_cred["credential_id"], revoked_by=str(sa["_id"]), db=db_or_skip)
    assert client.get("/api/v1/whoami", headers={"X-Api-Key": raw_api}).status_code == 401
