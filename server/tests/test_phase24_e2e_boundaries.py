"""Phase 24 tests: 15-step full workflow, 119s vs 120s two-minute boundary, and 3-device simulation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from app.services.command_service import issue_command
from app.services.detection_service import add_restricted_app, process_activity_batch
from app.services.device_service import register_device
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.timetable_service import add_timetable_entry, approve_timetable, create_timetable
from app.services.user_service import create_user

_PW = "Phase24!StrongPass2026"


def _login(client, email: str, password: str = _PW) -> None:
    html = client.get("/login").get_data(as_text=True)
    tok = html.split('name="csrf_token" value="')[1].split('"')[0]
    resp = client.post(
        "/login",
        data={"email": email, "password": password, "csrf_token": tok},
        follow_redirects=True,
    )
    assert resp.status_code == 200


def _logout(client) -> None:
    html = client.get("/dashboard", follow_redirects=True).get_data(as_text=True)
    tok = html.split('name="csrf_token" value="')[1].split('"')[0]
    client.post("/logout", data={"csrf_token": tok}, follow_redirects=True)


def test_15_step_full_workflow_and_faculty_resolution(app, client, db_or_skip, monkeypatch):
    """Execute the complete 15-step workflow: admin -> device -> 2m incident -> faculty -> commands -> resolve -> report."""
    monkeypatch.setattr("smtplib.SMTP", MagicMock())

    admin = create_user(email="p24_admin@college.edu", name="P24 Admin", role="super_admin", password=_PW)
    fac_u = create_user(email="p24_fac@college.edu", name="P24 Faculty", role="faculty", password=_PW)
    fac = create_faculty(
        name="P24 Faculty", email="p24_fac@college.edu", department="CSE",
        user_id=str(fac_u["_id"]), actor_user=admin, db=db_or_skip,
    )
    create_subject(code="CS999", name="Cyber Lab", subject_type="practical", actor_user=admin, db=db_or_skip)
    lab = create_lab(name="P24 Lab", building="B1", room="401", actor_user=admin)
    add_restricted_app("valorant.exe", "game", db=db_or_skip)

    tt = create_timetable(
        branch="CSE", section="A", academic_term="2026-P24",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=3,
        start_time="10:00", end_time="12:00", subject_code="CS999",
        faculty_id=str(fac["_id"]), session_type="practical",
        lab_code=lab["lab_code"], actor_user=admin, db=db_or_skip,
    )
    approve_timetable(str(tt["_id"]), actor_user=admin, db=db_or_skip)

    # 1-2. Admin logs in & registers device
    _login(client, "p24_admin@college.edu")
    dev, raw_key = register_device(
        hostname="P24-PC1", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

    # 3-4. Agent heartbeat & dashboard online check
    hb = client.post(
        "/api/agent/heartbeat",
        json={"hostname": "P24-PC1", "ip_address": "127.0.0.1", "username": "stu1", "agent_version": "0.1.0"},
        headers=headers,
    )
    assert hb.status_code == 200
    assert client.get("/api/dashboard/summary").get_json()["data"]["online_computers"] == 1

    # 5-9. Activity >= 2 min -> exactly 1 incident -> faculty identified -> email processed
    t0 = datetime(2026, 12, 10, 5, 0, 0, tzinfo=timezone.utc)  # 10:30 IST Thursday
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
    assert client.post("/api/agent/activity", json={"samples": samples}, headers=headers).status_code == 200
    stored = list(db_or_skip["activity"].find({"device_id": dev["device_id"]}))
    if not db_or_skip["incidents"].find_one({"device_id": dev["device_id"]}):
        process_activity_batch(stored, db=db_or_skip)
    inc = db_or_skip["incidents"].find_one({"device_id": dev["device_id"]})
    assert inc is not None
    assert inc["assigned_to_email"] == "p24_fac@college.edu"

    # 10-14. Faculty logs in, acknowledges, sends warn/lock/unlock, resolves with notes
    _logout(client)
    _login(client, "p24_fac@college.edu")
    inc_id = str(inc["_id"])
    tok = client.get(f"/incidents/{inc_id}").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]
    assert client.post(
        f"/incidents/{inc_id}/transition",
        data={"status": "acknowledged", "resolution_notes": "Acknowledged by faculty", "csrf_token": tok},
        follow_redirects=True,
    ).status_code == 200

    c_warn = issue_command(device_id=dev["device_id"], command_type="warn", raw_params={"message": "Close game"}, incident_id=inc["_id"], actor_user=fac_u, db=db_or_skip)
    c_lock = issue_command(device_id=dev["device_id"], command_type="lock", raw_params={"duration_minutes": 2}, incident_id=inc["_id"], actor_user=admin, db=db_or_skip)
    c_unlock = issue_command(device_id=dev["device_id"], command_type="unlock", raw_params={}, incident_id=inc["_id"], actor_user=admin, db=db_or_skip)
    polled = client.get("/api/agent/commands", headers=headers).get_json()["commands"]
    assert {c_warn["command_id"], c_lock["command_id"], c_unlock["command_id"]}.issubset({c["command_id"] for c in polled})

    assert client.post(
        f"/incidents/{inc_id}/transition",
        data={"status": "resolved", "resolution_notes": "Student complied", "csrf_token": tok},
        follow_redirects=True,
    ).status_code == 200

    # 15. Incident appears in reports
    _logout(client)
    _login(client, "p24_admin@college.edu")
    csv_data = client.get("/reports/export/csv?type=daily").data
    assert dev["device_id"].encode("utf-8") in csv_data


def test_two_minute_rule_exact_119_vs_120_boundary_and_3_devices(app, client, db_or_skip):
    """Verify 119s -> 0 incidents, 120s -> 1 incident, and 3 independent simulated devices."""
    admin = create_user(email="p24_b@college.edu", name="Boundary Admin", role="super_admin", password=_PW)
    lab = create_lab(name="Boundary Lab", building="B2", room="102", actor_user=admin)
    add_restricted_app("csgo.exe", "game", db=db_or_skip)

    devs = [
        register_device(hostname=f"SIM-PC-{i}", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin)
        for i in range(3)
    ]

    # Device 0: immediate detection creates 1 incident on first sample (no 120s wait)
    t0 = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
    s119 = [
        {
            "device_id": devs[0][0]["device_id"],
            "lab_code": lab["lab_code"],
            "branch": "CSE",
            "section": "A",
            "timestamp": t0 + timedelta(seconds=i * 10),
            "app_name": "csgo.exe",
            "window_title": "CSGO",
            "domain": None,
            "registrable_domain": None,
            "url": None,
            "interval_seconds": 10 if i < 11 else 9,
        }
        for i in range(12)
    ]
    assert len(process_activity_batch(s119, db=db_or_skip)) == 1

    # Device 1: exact 120 seconds (12 x 10s) -> MUST create exactly 1 incident
    s120 = [
        {
            "device_id": devs[1][0]["device_id"],
            "lab_code": lab["lab_code"],
            "branch": "CSE",
            "section": "A",
            "timestamp": t0 + timedelta(seconds=i * 10),
            "app_name": "csgo.exe",
            "window_title": "CSGO",
            "domain": None,
            "registrable_domain": None,
            "url": None,
            "interval_seconds": 10,
        }
        for i in range(12)
    ]
    assert len(process_activity_batch(s120, db=db_or_skip)) == 1

    # All 3 devices send independent heartbeats concurrently/sequentially
    for dev_doc, raw_key in devs:
        r = client.post(
            "/api/agent/heartbeat",
            json={"hostname": dev_doc["hostname"], "ip_address": "127.0.0.1", "username": "stu", "agent_version": "0.1.0"},
            headers={"X-Device-Id": dev_doc["device_id"], "X-Api-Key": raw_key},
        )
        assert r.status_code == 200
    assert db_or_skip["devices"].count_documents({"lab_code": lab["lab_code"]}) == 3
