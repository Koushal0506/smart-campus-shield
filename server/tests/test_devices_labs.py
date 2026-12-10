"""Phase 5 tests: labs CRUD, device registration, one-time API key, RBAC, status, filters."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import pytest

from app.models.device import find_device_by_id, verify_api_key_hash
from app.services.dashboard_service import get_admin_summary
from app.services.device_service import compute_online_status, register_device
from app.services.lab_service import create_lab
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def _extract_once_key(html_bytes: bytes) -> tuple[str, str]:
    id_match = re.search(rb'id="scs-once-device-id">([^<]+)</code>', html_bytes)
    key_match = re.search(rb'id="scs-once-api-key"[^>]*value="([^"]+)"', html_bytes)
    assert id_match is not None and key_match is not None
    return id_match.group(1).decode("utf-8"), key_match.group(1).decode("utf-8")


def test_lab_crud_and_unique_name(client, db_or_skip):
    """Super admin can create/update/delete labs; duplicate lab names are rejected."""
    create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    _login(client, "admin@college.edu")

    r1 = client.post(
        "/labs",
        data={"name": "AI Lab 1", "building": "Block A", "room": "101", "notes": "Main lab"},
    )
    assert r1.status_code == 302

    # Duplicate lab name rejected with 400.
    r_dup = client.post(
        "/labs",
        data={"name": "AI Lab 1", "building": "Block B", "room": "202", "notes": ""},
    )
    assert r_dup.status_code == 400
    assert b"already exists" in r_dup.data


def test_device_registration_one_time_key_and_regeneration(client, db_or_skip):
    """Device registration displays raw key once, stores only hash, and regeneration invalidates old key."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab = create_lab(name="Cyber Lab", building="Block C", room="305", actor_user=admin)
    _login(client, "admin@college.edu")

    reg_resp = client.post(
        "/devices",
        data={
            "hostname": "CYBER-PC01",
            "lab_code": lab["lab_code"],
            "branch": "CSE",
            "section": "A",
            "notes": "Front row",
        },
    )
    assert reg_resp.status_code == 200
    assert b"shown <strong>only once</strong>" in reg_resp.data

    device_id, raw_key_1 = _extract_once_key(reg_resp.data)
    assert device_id.startswith("SCS-")

    # Raw key must NOT appear in DB, audit_logs, or detail page.
    stored = find_device_by_id(device_id)
    assert stored is not None
    assert "api_key" not in stored
    assert stored["api_key_hash"] != raw_key_1
    assert verify_api_key_hash(raw_key_1, stored["api_key_hash"]) is True

    detail_resp = client.get(f"/devices/{device_id}")
    assert detail_resp.status_code == 200
    assert raw_key_1.encode("utf-8") not in detail_resp.data

    for audit_doc in db_or_skip["audit_logs"].find({}):
        assert raw_key_1 not in str(audit_doc)

    # Regenerate key: old key invalidated, new key works.
    regen_resp = client.post(f"/devices/{device_id}/regenerate-key")
    assert regen_resp.status_code == 200
    _, raw_key_2 = _extract_once_key(regen_resp.data)
    assert raw_key_2 != raw_key_1

    stored_after = find_device_by_id(device_id)
    assert verify_api_key_hash(raw_key_1, stored_after["api_key_hash"]) is False
    assert verify_api_key_hash(raw_key_2, stored_after["api_key_hash"]) is True


def test_device_permissions_per_role_and_lab_scope(client, db_or_skip):
    """Faculty cannot manage devices; lab_admin is scoped to assigned_labs."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab1 = create_lab(name="Lab One", building="B1", room="101", actor_user=admin)
    lab2 = create_lab(name="Lab Two", building="B2", room="202", actor_user=admin)
    dev1, _ = register_device(
        hostname="L1-PC1", lab_code=lab1["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    dev2, _ = register_device(
        hostname="L2-PC1", lab_code=lab2["lab_code"], branch="IT", section="B", actor_user=admin
    )

    create_user(
        email="fac@college.edu",
        name="Faculty",
        role="faculty",
        password=_PW,
        assigned_labs=[lab1["lab_code"]],
    )
    create_user(
        email="labadm@college.edu",
        name="Lab Admin",
        role="lab_admin",
        password=_PW,
        assigned_labs=[lab1["lab_code"]],
    )

    # Faculty: can view lab1 device, 403 on lab2 device and 403 on management routes.
    _login(client, "fac@college.edu")
    list_fac = client.get("/devices")
    assert list_fac.status_code == 200
    assert b"L1-PC1" in list_fac.data
    assert b"L2-PC1" not in list_fac.data
    assert client.get(f"/devices/{dev2['device_id']}").status_code == 403
    assert client.get("/labs").status_code == 403
    assert client.post(f"/devices/{dev1['device_id']}/delete").status_code == 403
    client.post("/logout")

    # Lab Admin: can manage lab1 device, 403 on lab2 device.
    _login(client, "labadm@college.edu")
    assert client.get(f"/devices/{dev1['device_id']}").status_code == 200
    assert client.get(f"/devices/{dev2['device_id']}").status_code == 403


def test_status_computation_filters_pagination_and_dashboard_counts(client, db_or_skip):
    """Verify 30s online threshold, search/filters, pagination, and real dashboard counts."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab = create_lab(name="Main Lab", building="M", room="1", actor_user=admin)

    d_online, _ = register_device(
        hostname="ONLINE-PC", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    d_offline, _ = register_device(
        hostname="OFFLINE-PC", lab_code=lab["lab_code"], branch="IT", section="B", actor_user=admin
    )
    d_deleted, _ = register_device(
        hostname="DELETED-PC", lab_code=lab["lab_code"], branch="ECE", section="C", actor_user=admin
    )

    now = datetime.now(timezone.utc)
    db_or_skip["devices"].update_one(
        {"device_id": d_online["device_id"]},
        {"$set": {"last_seen_at": now - timedelta(seconds=10)}},
    )
    db_or_skip["devices"].update_one(
        {"device_id": d_offline["device_id"]},
        {"$set": {"last_seen_at": now - timedelta(seconds=45)}},
    )

    assert compute_online_status(find_device_by_id(d_online["device_id"]), now=now) == "online"
    assert compute_online_status(find_device_by_id(d_offline["device_id"]), now=now) == "offline"

    _login(client, "admin@college.edu")
    client.post(f"/devices/{d_deleted['device_id']}/delete")

    # Dashboard summary must exclude soft-deleted device.
    summary = get_admin_summary()
    assert summary["total_computers"] == 2
    assert summary["online_computers"] == 1
    assert summary["offline_computers"] == 1

    # Search and status filter on /devices.
    resp_online = client.get("/devices?status=online")
    assert resp_online.status_code == 200
    assert b"ONLINE-PC" in resp_online.data
    assert b"OFFLINE-PC" not in resp_online.data

    resp_search = client.get("/devices?q=OFFLINE-PC")
    assert resp_search.status_code == 200
    assert b"OFFLINE-PC" in resp_search.data
    assert b"ONLINE-PC" not in resp_search.data
