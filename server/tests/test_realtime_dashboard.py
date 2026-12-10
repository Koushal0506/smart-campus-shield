"""Phase 13 tests: Lab Admin dashboard, live feed polling API, and audit log viewer."""

from __future__ import annotations

from datetime import datetime, timezone
from app.services.device_service import register_device
from app.services.lab_service import create_lab
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def test_lab_admin_dashboard_and_live_feed_api(client, db_or_skip):
    """Lab Admin dashboard shows scoped lab computers & incidents; /api/dashboard/live returns real feed."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab1 = create_lab(name="Lab One", building="B1", room="101", actor_user=admin)
    lab2 = create_lab(name="Lab Two", building="B2", room="202", actor_user=admin)
    d1, _ = register_device(hostname="LAB1-PC1", lab_code=lab1["lab_code"], branch="CSE", section="A", actor_user=admin)
    d2, _ = register_device(hostname="LAB2-PC1", lab_code=lab2["lab_code"], branch="IT", section="B", actor_user=admin)

    create_user(
        email="labadm@college.edu", name="Lab Adm", role="lab_admin",
        password=_PW, assigned_labs=[lab1["lab_code"]],
    )

    now = datetime.now(timezone.utc)
    db_or_skip["incidents"].insert_one(
        {
            "device_id": d1["device_id"], "lab_code": lab1["lab_code"], "branch": "CSE", "section": "A",
            "category": "game", "severity": "medium", "risk_score": 45, "status": "open",
            "assigned_to_name": "Lab Adm", "created_at": now, "updated_at": now,
        }
    )

    assert client.get("/api/dashboard/live").status_code == 401

    _login(client, "labadm@college.edu")
    lab_page = client.get("/lab/dashboard")
    assert lab_page.status_code == 200
    assert b"LAB1-PC1" in lab_page.data
    assert b"LAB2-PC1" not in lab_page.data

    live_resp = client.get("/api/dashboard/live")
    assert live_resp.status_code == 200
    assert len(live_resp.get_json()["data"]["incidents"]) == 1
    client.post("/logout")

    _login(client, "admin@college.edu")
    live_admin = client.get("/api/dashboard/live")
    assert live_admin.status_code == 200
    assert live_admin.get_json()["data"]["summary"]["total_computers"] == 2


def test_audit_logs_viewer_permissions_and_filter(client, db_or_skip):
    """Super/College Admin can view and filter /audit-logs; Faculty and Lab Admin receive 403."""
    create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    create_user(email="fac@college.edu", name="Fac", role="faculty", password=_PW)
    create_user(email="lab@college.edu", name="Lab", role="lab_admin", password=_PW)

    _login(client, "fac@college.edu")
    assert client.get("/audit-logs").status_code == 403
    client.post("/logout")

    _login(client, "lab@college.edu")
    assert client.get("/audit-logs").status_code == 403
    client.post("/logout")

    _login(client, "admin@college.edu")
    r = client.get("/audit-logs?action=login_success")
    assert r.status_code == 200
    assert b"login_success" in r.data
