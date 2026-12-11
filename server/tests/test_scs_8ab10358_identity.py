"""Focused identity & device verification tests for real device SCS-8AB10358 and user SCU-0008."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib

from app.ai.classifier import train_classifier
from app.services.detection_service import add_restricted_domain, process_activity_batch
from app.services.email_service import build_incident_email_bodies, send_student_welcome_and_verification_email


def _seed_real_identity_mirror(db) -> None:
    """Mirror the real SCS-8AB10358 / SCU-0008 / LAB-1 schema into the isolated test DB."""
    now = datetime.now(timezone.utc)
    db["labs"].insert_one(
        {"lab_code": "LAB-1", "name": "LAB-1", "branch": "CSE", "section": "CS-3", "created_at": now}
    )
    db["users"].insert_one(
        {
            "user_id": "SCU-0008",
            "name": "Koushal Fand",
            "email": "koushal.fandcse2024@indoreinstitute.com",
            "role": "user",
            "is_active": True,
            "is_deleted": False,
            "created_at": now,
        }
    )
    db["student_registrations"].insert_one(
        {
            "user_id": "SCU-0008",
            "full_name": "Koushal Fand",
            "enrollment_number": "0818CS241165",
            "email": "koushal.fandcse2024@indoreinstitute.com",
            "branch": "CSE",
            "section": "CS-3",
            "os_platform": "windows",
            "registration_status": "registered",
            "verification_status": "verified",
            "enrollment_status": "enrolled",
            "device_ids": ["SCS-8AB10358"],
            "is_active": True,
            "created_at": now,
        }
    )
    raw_key = "test_only_device_key_scs_8ab10358"
    db["devices"].insert_one(
        {
            "device_id": "SCS-8AB10358",
            "hostname": "SCU-0008",
            "hostname_reported": "Laptop",
            "student_user_id": "SCU-0008",
            "os_platform": "windows",
            "lab_code": "LAB-1",
            "branch": "CSE",
            "section": "CS-3",
            "status": "active",
            "is_deleted": False,
            "api_key_hash": hashlib.sha256(raw_key.encode("utf-8")).hexdigest(),
            "created_at": now,
            "updated_at": now,
        }
    )


def test_scs_8ab10358_heartbeat_activity_ai_incident_and_emails(client, db_or_skip) -> None:
    """Tests 4-10: Heartbeat, activity, AI detection, incident identity, registration & faculty emails for SCS-8AB10358."""
    db = db_or_skip
    _seed_real_identity_mirror(db)
    train_classifier(db=db)
    add_restricted_domain("poki.com", "game", db=db)

    # TEST 4: Heartbeat updates SCS-8AB10358
    hb = client.post(
        "/api/agent/heartbeat",
        headers={"X-Device-ID": "SCS-8AB10358", "X-API-Key": "test_only_device_key_scs_8ab10358"},
        json={
            "hostname": "Laptop",
            "ip_address": "192.168.29.79",
            "username": "koush",
            "agent_version": "0.1.0-phase16",
        },
    )
    assert hb.status_code == 200
    updated_dev = db["devices"].find_one({"device_id": "SCS-8AB10358"})
    assert updated_dev is not None
    assert updated_dev.get("last_seen_at") is not None
    assert updated_dev.get("student_user_id") == "SCU-0008"

    # TEST 5, 6, 7: Activity, AI detection, and incident identity for SCS-8AB10358
    sample = {
        "device_id": "SCS-8AB10358",
        "lab_code": "LAB-1",
        "branch": "CSE",
        "section": "CS-3",
        "event_type": "browser",
        "app_name": "chrome.exe",
        "window_title": "Poki - Free Online Games",
        "domain": "poki.com",
        "url": "https://poki.com/",
        "timestamp": datetime.now(timezone.utc),
    }
    incidents = process_activity_batch([sample], db=db)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["device_id"] == "SCS-8AB10358"
    assert inc["device_name"] == "Laptop"
    assert inc["student_user_id"] == "SCU-0008"
    assert inc["student_name"] == "Koushal Fand"
    assert inc["branch"] == "CSE"
    assert inc["section"] == "CS-3"

    # TEST 8: Registration email uses real SCU-0008, role, and never SCU-0007
    job_id = send_student_welcome_and_verification_email(
        {"email": "koushal.fandcse2024@indoreinstitute.com"},
        verify_token="tok_verify_test_only",
        db=db,
        async_send=False,
    )
    assert job_id is not None
    reg_log = db["email_logs"].find_one({"_id": job_id})
    assert reg_log is not None
    assert "SCU-0008" in reg_log["text_body"]
    assert "Koushal Fand" in reg_log["text_body"]
    assert "Role: user" in reg_log["text_body"]
    assert "SCU-0007" not in reg_log["text_body"]

    # TEST 9 & 10: Faculty notification email uses real incident ID, SCS-8AB10358, Laptop, SCU-0008, no placeholders
    subject, text_body, html_body = build_incident_email_bodies(inc)
    assert "SCS-8AB10358" in text_body
    assert "Device Name: Laptop" in text_body
    assert "SCU-0008" in text_body
    assert "Koushal Fand" in text_body
    assert "CSE" in text_body and "CS-3" in text_body
    assert str(inc["_id"]) in text_body
    assert "Riya Sharma" not in text_body and "riya@college.edu" not in text_body
    assert "SCS-0001" not in text_body and "SCU-0007" not in text_body
    assert "SCS-8AB10358" in html_body and "Laptop" in html_body
