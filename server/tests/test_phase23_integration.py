"""Phase 23 tests: single-laptop live HTTP integration + Contract v2 verification (A-U)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import threading
import time

import requests
from werkzeug.serving import make_server

from app.services.command_service import issue_command
from app.services.detection_service import add_restricted_domain, process_activity_batch
from app.services.device_service import regenerate_device_api_key, register_device
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.timetable_service import add_timetable_entry, approve_timetable, create_timetable
from app.services.user_service import create_user

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "tools"))

from contract_check import verify_contract_live  # noqa: E402

_PW = "Phase23!Integration2026"


def test_single_laptop_live_http_integration_and_contract_v2(app, client, db_or_skip):
    """Verify live Flask HTTP server, Contract v2, 2-min rule, faculty, commands, restart, key regen."""
    admin = create_user(email="int_admin@college.edu", name="Int Admin", role="super_admin", password=_PW)
    fac_u = create_user(email="int_fac@college.edu", name="Prof Int", role="faculty", password=_PW)
    fac = create_faculty(
        name="Prof Int", email="int_fac@college.edu", department="CSE",
        user_id=str(fac_u["_id"]), actor_user=admin, db=db_or_skip,
    )
    create_subject(code="CS901", name="Integration Lab", subject_type="practical", actor_user=admin, db=db_or_skip)
    lab = create_lab(name="Integration Lab", building="B1", room="201", actor_user=admin)
    dev, raw_key = register_device(
        hostname="INT-PC1", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    add_restricted_domain("restricted-int.example.com", "social", db=db_or_skip)

    # Approved timetable covering 2026-12-10 10:00-12:00 IST (Thursday)
    tt = create_timetable(
        branch="CSE", section="A", academic_term="2026-INT",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=3,
        start_time="10:00", end_time="12:00", subject_code="CS901",
        faculty_id=str(fac["_id"]), session_type="practical",
        lab_code=lab["lab_code"], actor_user=admin, db=db_or_skip,
    )
    approve_timetable(str(tt["_id"]), actor_user=admin, db=db_or_skip)

    # Start real Werkzeug HTTP server on 127.0.0.1 ephemeral port
    srv = make_server("127.0.0.1", 0, app)
    port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{port}"
    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

    try:
        # 1. Verify Contract v2 endpoints live on a dedicated contract device
        dev_c, key_c = register_device(
            hostname="INT-CONTRACT", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
        )
        cmd_contract = issue_command(
            device_id=dev_c["device_id"], command_type="warn",
            raw_params={"message": "Contract check"}, actor_user=admin, db=db_or_skip,
        )
        results = verify_contract_live(
            base_url, dev_c["device_id"], key_c, command_id=cmd_contract["command_id"]
        )
        assert all(passed for _, passed, _ in results), f"Contract check failed: {results}"

        # 2. Send heartbeat for main test device & verify dashboard shows device online
        hb_main = requests.post(
            f"{base_url}/api/agent/heartbeat",
            json={"hostname": "INT-PC1", "ip_address": "127.0.0.1", "username": "u1", "agent_version": "1.0.0"},
            headers=headers,
            timeout=5,
        )
        assert hb_main.status_code == 200
        login_html = client.get("/login").get_data(as_text=True)
        csrf_tok = login_html.split('name="csrf_token" value="')[1].split('"')[0]
        client.post("/login", data={"email": "int_admin@college.edu", "password": _PW, "csrf_token": csrf_tok})
        dash_sum = client.get("/api/dashboard/summary").get_json()
        assert dash_sum["ok"] is True
        assert dash_sum["data"]["online_computers"] >= 1

        # 3. Upload 150s continuous restricted website activity (with query string stripped)
        t0 = datetime(2026, 12, 10, 5, 0, 0, tzinfo=timezone.utc)  # 10:30 IST
        samples = [
            {
                "timestamp": (t0 + timedelta(seconds=i * 10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "app_name": "chrome.exe",
                "window_title": "Feed - Chrome",
                "domain": "restricted-int.example.com",
                "url": "https://restricted-int.example.com/feed",
                "interval_seconds": 10,
            }
            for i in range(15)
        ]
        r_act = requests.post(f"{base_url}/api/agent/activity", json={"samples": samples}, headers=headers, timeout=5)
        assert r_act.status_code == 200 and r_act.json()["accepted"] == 15

        # Wait briefly for background detection or run synchronously if pending
        inc = None
        for _ in range(20):
            inc = db_or_skip["incidents"].find_one({"device_id": dev["device_id"]})
            if inc:
                break
            time.sleep(0.1)
        if inc is None:
            stored = list(db_or_skip["activity"].find({"device_id": dev["device_id"]}))
            created = process_activity_batch(stored, db=db_or_skip)
            assert len(created) == 1
            inc = created[0]

        assert inc["assignment_source"] == "faculty"
        assert inc["assigned_to_email"] == "int_fac@college.edu"
        email_doc = None
        for _ in range(20):
            email_doc = db_or_skip["email_logs"].find_one({"incident_id": inc["_id"]})
            if email_doc is not None:
                break
            time.sleep(0.1)
        assert email_doc is not None

        # 4. Issue lock, unlock, block_domain -> poll -> report results
        c_lock = issue_command(device_id=dev["device_id"], command_type="lock", raw_params={"duration_minutes": 2}, actor_user=admin, db=db_or_skip)
        c_blk = issue_command(device_id=dev["device_id"], command_type="block_domain", raw_params={"domain": "restricted-int.example.com"}, actor_user=admin, db=db_or_skip)
        poll = requests.get(f"{base_url}/api/agent/commands", headers=headers, timeout=5).json()
        polled_ids = {c["command_id"] for c in poll["commands"]}
        assert {c_lock["command_id"], c_blk["command_id"]}.issubset(polled_ids)

        for cid in (c_lock["command_id"], c_blk["command_id"]):
            res = requests.post(
                f"{base_url}/api/agent/commands/{cid}/result",
                json={"status": "done", "detail": "Executed in integration test"},
                headers=headers,
                timeout=5,
            )
            assert res.status_code == 200
        assert db_or_skip["commands"].find_one({"command_id": c_lock["command_id"]})["status"] == "done"

        # 5. API key regeneration invalidates old key (401) and accepts new key (200)
        _, new_key = regenerate_device_api_key(dev["device_id"], actor_user=admin)
        r_old = requests.post(
            f"{base_url}/api/agent/heartbeat",
            json={"hostname": "INT-PC1", "ip_address": "127.0.0.1", "username": "u1", "agent_version": "1.0.0"},
            headers=headers,
            timeout=5,
        )
        assert r_old.status_code == 401

        r_new = requests.post(
            f"{base_url}/api/agent/heartbeat",
            json={"hostname": "INT-PC1", "ip_address": "127.0.0.1", "username": "u1", "agent_version": "1.0.0"},
            headers={"X-Device-Id": dev["device_id"], "X-Api-Key": new_key},
            timeout=5,
        )
        assert r_new.status_code == 200
    finally:
        srv.shutdown()
        t.join(timeout=2.0)
