"""Phase 14 tests: 6-command whitelist, validation, RBAC, expiry, rate limits, faculty dashboard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pytest

from app import create_app
from app.config import TestingConfig
from app.extensions import limiter, mongo
from app.models.db import get_db, ping_db
from app.security.validators import ValidationError
from app.services.command_service import (
    cancel_command,
    expire_pending_commands,
    issue_command,
    validate_command_params,
)
from app.services.device_service import register_device
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.timetable_service import add_timetable_entry, approve_timetable, create_timetable, get_college_timezone
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def test_command_parameter_validation_and_protected_processes():
    """Validate all 6 commands, reject protected/path/wildcard processes and unknown commands."""
    with pytest.raises(ValidationError):
        validate_command_params("shell_exec", {"cmd": "whoami"})
    with pytest.raises(ValidationError):
        validate_command_params("warn", {"message": "A" * 201})
    with pytest.raises(ValidationError):
        validate_command_params("kill_process", {"process_name": "lsass.exe"})
    with pytest.raises(ValidationError):
        validate_command_params("kill_process", {"process_name": r"C:\Windows\notepad.exe"})
    with pytest.raises(ValidationError):
        validate_command_params("kill_process", {"process_name": "*.exe"})
    with pytest.raises(ValidationError):
        validate_command_params("lock", {"duration_minutes": 121})
    with pytest.raises(ValidationError):
        validate_command_params("unlock", {"extra": "not_allowed"})
    with pytest.raises(ValidationError):
        validate_command_params("block_domain", {"domain": "https://bad.com/path"})

    assert validate_command_params("warn", {"message": "Stay on task"}) == {"message": "Stay on task"}
    assert validate_command_params("kill_process", {"process_name": "steam.exe"}) == {"process_name": "steam.exe"}
    assert validate_command_params("lock", {"duration_minutes": "10"}) == {"duration_minutes": 10}
    assert validate_command_params("unlock", {}) == {}
    assert validate_command_params("block_domain", {"domain": "TWITCH.TV"}) == {"domain": "twitch.tv"}


def test_command_permissions_and_faculty_scope(client, db_or_skip):
    """Faculty cannot block domains or control unrelated labs; allowed on active class or assigned incident."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    fac_u = create_user(email="fac@college.edu", name="Fac", role="faculty", password=_PW)
    fac_doc = create_faculty(
        name="Fac", email="fac@college.edu", department="CSE",
        user_id=str(fac_u["_id"]), actor_user=admin, db=db_or_skip,
    )
    lab1 = create_lab(name="Lab 1", building="B1", room="101", actor_user=admin)
    lab2 = create_lab(name="Lab 2", building="B2", room="202", actor_user=admin)
    d1, _ = register_device(hostname="L1-PC1", lab_code=lab1["lab_code"], branch="CSE", section="A", actor_user=admin)
    d2, _ = register_device(hostname="L2-PC1", lab_code=lab2["lab_code"], branch="IT", section="B", actor_user=admin)

    # Faculty denied on unrelated d1 and d2, and always denied block_domain.
    with pytest.raises(PermissionError):
        issue_command(device_id=d1["device_id"], command_type="warn", raw_params={"message": "Hi"}, actor_user=fac_u, db=db_or_skip)
    with pytest.raises(PermissionError):
        issue_command(device_id=d1["device_id"], command_type="block_domain", raw_params={"domain": "twitch.tv"}, actor_user=fac_u, db=db_or_skip)

    # Assign an active incident on d1 to fac_u -> faculty can now warn d1, still denied on d2.
    now = datetime.now(timezone.utc)
    db_or_skip["incidents"].insert_one(
        {
            "device_id": d1["device_id"], "lab_code": lab1["lab_code"], "branch": "CSE", "section": "A",
            "category": "game", "severity": "medium", "risk_score": 45, "risk_factors": [],
            "status": "open", "assigned_to": fac_u["_id"], "assigned_faculty_id": fac_doc["_id"],
            "created_at": now, "updated_at": now,
        }
    )
    cmd = issue_command(device_id=d1["device_id"], command_type="warn", raw_params={"message": "Close game"}, actor_user=fac_u, db=db_or_skip)
    assert cmd["status"] == "pending"
    assert db_or_skip["audit_logs"].find_one({"action": "command_created", "target_id": d1["device_id"]}) is not None

    with pytest.raises(PermissionError):
        issue_command(device_id=d2["device_id"], command_type="warn", raw_params={"message": "Hi"}, actor_user=fac_u, db=db_or_skip)


def test_command_expiry_cancellation_and_duplicate_result(client, db_or_skip):
    """Expired pending commands become 'expired'; cancel works on pending; duplicate result is idempotent."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab = create_lab(name="Exp Lab", building="B1", room="103", actor_user=admin)
    dev, raw_key = register_device(hostname="EXP-PC", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin)

    c_exp = issue_command(device_id=dev["device_id"], command_type="warn", raw_params={"message": "Old"}, ttl_seconds=30, actor_user=admin, db=db_or_skip)
    expired_count = expire_pending_commands(db=db_or_skip, now=datetime.now(timezone.utc) + timedelta(minutes=5))
    assert expired_count == 1
    assert db_or_skip["commands"].find_one({"command_id": c_exp["command_id"]})["status"] == "expired"

    c_can = issue_command(device_id=dev["device_id"], command_type="unlock", raw_params={}, actor_user=admin, db=db_or_skip)
    assert cancel_command(c_can["command_id"], actor_user=admin, db=db_or_skip) is True
    assert db_or_skip["commands"].find_one({"command_id": c_can["command_id"]})["status"] == "cancelled"

    # Active command delivered via Contract v2 endpoint + duplicate result is idempotent.
    c_ok = issue_command(device_id=dev["device_id"], command_type="warn", raw_params={"message": "Live"}, actor_user=admin, db=db_or_skip)
    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}
    poll = client.get("/api/agent/commands", headers=headers)
    assert poll.status_code == 200
    assert len(poll.get_json()["commands"]) == 1

    r1 = client.post(f"/api/agent/commands/{c_ok['command_id']}/result", json={"status": "done", "detail": "Shown"}, headers=headers)
    r2 = client.post(f"/api/agent/commands/{c_ok['command_id']}/result", json={"status": "done", "detail": "Repeat"}, headers=headers)
    assert r1.status_code == 200 and r2.status_code == 200


def test_faculty_dashboard_and_command_rate_limit(monkeypatch):
    """Faculty dashboard renders real current class; command issue enforces per-device 429 rate limit."""
    monkeypatch.setattr(TestingConfig, "RATELIMIT_ENABLED", True)
    monkeypatch.setattr(limiter, "enabled", True)
    app = create_app("testing")
    if not ping_db():
        mongo.close()
        pytest.skip("MongoDB not reachable.")

    try:
        db = get_db()
        for name in db.list_collection_names():
            db.drop_collection(name)

        admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
        fac_u = create_user(email="fac@college.edu", name="Fac", role="faculty", password=_PW)
        fac = create_faculty(name="Fac", email="fac@college.edu", department="CSE", user_id=str(fac_u["_id"]), actor_user=admin, db=db)
        create_subject(code="CS701", name="Cloud", subject_type="practical", actor_user=admin, db=db)
        lab = create_lab(name="Cloud Lab", building="B1", room="104", actor_user=admin)
        dev, _ = register_device(hostname="CLD-PC", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin)

        # Create approved class covering current local time.
        local_now = datetime.now(timezone.utc).astimezone(get_college_timezone())
        today_str = local_now.strftime("%Y-%m-%d")
        s_time = (local_now - timedelta(minutes=15)).strftime("%H:%M")
        e_time = (local_now + timedelta(minutes=45)).strftime("%H:%M")
        if e_time > s_time:
            tt = create_timetable(
                branch="CSE", section="A", academic_term="2026-S1",
                effective_from=today_str, effective_to=today_str, actor_user=admin, db=db,
            )
            add_timetable_entry(
                timetable_id=str(tt["_id"]), day_of_week=local_now.weekday(),
                start_time=s_time, end_time=e_time, subject_code="CS701",
                faculty_id=str(fac["_id"]), session_type="practical",
                lab_code=lab["lab_code"], actor_user=admin, db=db,
            )
            approve_timetable(str(tt["_id"]), actor_user=admin, db=db)

        c = app.test_client()
        _login(c, "fac@college.edu")
        dash = c.get("/faculty/dashboard")
        assert dash.status_code == 200
        if e_time > s_time:
            assert b"CS701" in dash.data
            assert b"CLD-PC" in dash.data
        c.post("/logout")

        # Per-device rate limit (10/minute) triggers 429 on 11th command.
        _login(c, "admin@college.edu")
        statuses = []
        for i in range(11):
            r = c.post(
                "/commands/issue",
                data={"device_id": dev["device_id"], "type": "warn", "message": f"Msg {i}"},
            )
            statuses.append(r.status_code)
        assert 429 in statuses
    finally:
        if ping_db():
            db = get_db()
            for name in db.list_collection_names():
                db.drop_collection(name)
        mongo.close()
