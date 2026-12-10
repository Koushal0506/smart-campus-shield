"""Tests for Phase 35: Administrator AI Assistant with real MongoDB records and RBAC enforcement."""

from datetime import datetime, timedelta, timezone
import pytest

from app.ai.orchestrator import AIOrchestrator
from app.services.assistant_service import query_admin_assistant


def test_admin_assistant_with_real_mongodb_records(db_or_skip):
    now = datetime.now(timezone.utc)
    db_or_skip["devices"].insert_many(
        [
            {"device_id": "SCS-A1", "lab_code": "LAB-1", "is_deleted": False, "last_seen": now},
            {"device_id": "SCS-A2", "lab_code": "LAB-1", "is_deleted": False, "last_seen": now - timedelta(hours=2)},
            {"device_id": "SCS-B1", "lab_code": "LAB-2", "is_deleted": False, "last_seen": now},
        ]
    )
    db_or_skip["incidents"].insert_many(
        [
            {
                "device_id": "SCS-A1",
                "lab_code": "LAB-1",
                "category": "game",
                "risk_score": 85,
                "severity": "high",
                "status": "open",
                "domain": "poki.com",
                "created_at": now - timedelta(days=1),
            },
            {
                "device_id": "SCS-A1",
                "lab_code": "LAB-1",
                "category": "game",
                "risk_score": 75,
                "severity": "high",
                "status": "acknowledged",
                "domain": "miniclip.com",
                "created_at": now - timedelta(hours=5),
            },
            {
                "device_id": "SCS-B1",
                "lab_code": "LAB-2",
                "category": "social",
                "risk_score": 45,
                "severity": "medium",
                "status": "resolved",
                "domain": "instagram.com",
                "created_at": now - timedelta(days=2),
            },
        ]
    )

    admin_user = {"role": "college_admin", "name": "College Admin"}
    # Keep offline test deterministic even when server/.env has live LLM keys
    orch = AIOrchestrator(enabled_providers={"gemini": False, "groq": False})

    res_lab = query_admin_assistant(
        "Which lab had the most incidents this week?",
        admin_user,
        db=db_or_skip,
        orchestrator=orch,
    )
    assert res_lab["ok"] is True
    assert "LAB-1" in res_lab["answer"]
    assert "2 incident(s)" in res_lab["answer"]

    res_cat = query_admin_assistant(
        "Which restricted activity category appeared most frequently?",
        admin_user,
        db=db_or_skip,
        orchestrator=orch,
    )
    assert "game" in res_cat["answer"]

    res_dev = query_admin_assistant(
        "Which devices have repeated incidents?",
        admin_user,
        db=db_or_skip,
        orchestrator=orch,
    )
    assert "SCS-A1 (2 incidents)" in res_dev["answer"]

    res_hr = query_admin_assistant(
        "Show high-risk incidents.",
        admin_user,
        db=db_or_skip,
        orchestrator=orch,
    )
    assert "SCS-A1" in res_hr["answer"]
    assert "85/100" in res_hr["answer"]

    res_sum = query_admin_assistant(
        "Summarize the security status of the college labs.",
        admin_user,
        db=db_or_skip,
        orchestrator=orch,
    )
    assert "3 registered computer(s)" in res_sum["answer"]
    assert "2 online" in res_sum["answer"]

    res_imp = query_admin_assistant(
        "What improvements should we make to lab security?",
        admin_user,
        db=db_or_skip,
        orchestrator=orch,
    )
    assert "LAB-1" in res_imp["answer"]


def test_admin_assistant_empty_db_never_invents_statistics(db_or_skip):
    admin_user = {"role": "super_admin", "name": "Super Admin"}
    orch = AIOrchestrator(enabled_providers={"gemini": False, "groq": False})
    res = query_admin_assistant(
        "Which lab had the most incidents this week?",
        admin_user,
        db=db_or_skip,
        orchestrator=orch,
    )
    assert "unavailable" in res["answer"].lower() or "no incidents" in res["answer"].lower()


def test_admin_assistant_rejects_unauthorized_roles_and_allows_admin_via_route(app, client, db_or_skip):
    # Service-level RBAC check
    with pytest.raises(PermissionError):
        query_admin_assistant("Show high-risk incidents.", {"role": "faculty"}, db=db_or_skip)
    with pytest.raises(PermissionError):
        query_admin_assistant("Show high-risk incidents.", {"role": "lab_admin"}, db=db_or_skip)

    # Create real faculty and college_admin users in test MongoDB
    now = datetime.now(timezone.utc)
    pw_hash = "test-only-placeholder-hash"
    fac_res = db_or_skip["users"].insert_one(
        {
            "email": "fac35@college.edu",
            "name": "Faculty 35",
            "role": "faculty",
            "password_hash": pw_hash,
            "is_active": True,
            "must_change_password": False,
            "created_at": now,
        }
    )
    adm_res = db_or_skip["users"].insert_one(
        {
            "email": "admin35@college.edu",
            "name": "Admin 35",
            "role": "college_admin",
            "password_hash": pw_hash,
            "is_active": True,
            "must_change_password": False,
            "created_at": now,
        }
    )

    # Unauthenticated -> 401/302
    unauth = client.post("/api/admin/assistant", json={"question": "Show high-risk incidents."})
    assert unauth.status_code in (302, 401, 403)

    # Faculty -> 403
    with client.session_transaction() as sess:
        sess["user_id"] = str(fac_res.inserted_id)
        sess["role"] = "faculty"
        sess["last_active_ts"] = now.timestamp()
    fac_resp = client.post("/api/admin/assistant", json={"question": "Show high-risk incidents."})
    assert fac_resp.status_code == 403

    # College admin -> 200
    with client.session_transaction() as sess:
        sess["user_id"] = str(adm_res.inserted_id)
        sess["role"] = "college_admin"
        sess["last_active_ts"] = now.timestamp()
    adm_resp = client.post("/api/admin/assistant", json={"question": "Summarize the security status of the college labs."})
    assert adm_resp.status_code == 200
    data = adm_resp.get_json()
    assert data["ok"] is True
    assert "Lab Security Summary" in data["verified_facts_summary"]
