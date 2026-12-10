"""Phase 7 tests: activity normalization, idempotency, privacy guard, health states, TTL & explain."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pytest

from app.models.device import find_device_by_id
from app.models.indexes import ensure_indexes
from app.services.activity_service import extract_registrable_domain
from app.services.device_service import compute_device_health, register_device
from app.services.lab_service import create_lab
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _utc_str(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def test_registrable_domain_extraction():
    """Registrable domain handles standard and two-level public suffixes."""
    assert extract_registrable_domain("DOCS.PYTHON.ORG") == "python.org"
    assert extract_registrable_domain("mail.google.co.uk") == "google.co.uk"
    assert extract_registrable_domain("localhost") == "localhost"
    assert extract_registrable_domain(None) is None


def test_privacy_guard_rejects_unknown_sample_fields(client, db_or_skip):
    """Activity endpoint rejects any sample containing non-whitelisted fields."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab = create_lab(name="Privacy Lab", building="B1", room="101", actor_user=admin)
    dev, raw_key = register_device(
        hostname="PRIV-PC", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

    bad_payload = {
        "samples": [
            {
                "timestamp": _utc_str(),
                "app_name": "chrome.exe",
                "window_title": "Docs",
                "domain": "docs.python.org",
                "url": "https://docs.python.org/3/",
                "interval_seconds": 10,
                "keystrokes": "secret",
            }
        ]
    }
    resp = client.post("/api/agent/activity", json=bad_payload, headers=headers)
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False
    assert db_or_skip["activity"].count_documents({}) == 0


def test_duplicate_replay_ignored_and_out_of_order_accepted(client, db_or_skip):
    """Idempotent bulk insert ignores duplicate replays and accepts out-of-order timestamps."""
    ensure_indexes(db=db_or_skip)
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab = create_lab(name="Replay Lab", building="B1", room="102", actor_user=admin)
    dev, raw_key = register_device(
        hostname="REP-PC", lab_code=lab["lab_code"], branch="IT", section="B", actor_user=admin
    )
    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

    now = datetime.now(timezone.utc)
    t_newer = _utc_str(now - timedelta(seconds=20))
    t_older = _utc_str(now - timedelta(seconds=90))

    s_newer = {
        "timestamp": t_newer,
        "app_name": "code.exe",
        "window_title": "main.py",
        "domain": "GITHUB.COM",
        "url": "https://github.com/org/repo?token=abc",
        "interval_seconds": 10,
    }
    s_older = {
        "timestamp": t_older,
        "app_name": "chrome.exe",
        "window_title": "Docs",
        "domain": "docs.python.org",
        "url": "https://docs.python.org/3/",
        "interval_seconds": 10,
    }

    r1 = client.post("/api/agent/activity", json={"samples": [s_newer, s_older]}, headers=headers)
    assert r1.status_code == 200
    assert r1.get_json() == {"ok": True, "accepted": 2}

    # Exact replay of s_newer must not duplicate the row.
    r_replay = client.post("/api/agent/activity", json={"samples": [s_newer]}, headers=headers)
    assert r_replay.status_code == 200
    assert r_replay.get_json() == {"ok": True, "accepted": 0}
    assert db_or_skip["activity"].count_documents({"device_id": dev["device_id"]}) == 2

    stored = db_or_skip["activity"].find_one({"device_id": dev["device_id"], "app_name": "code.exe"})
    assert stored["lab_code"] == lab["lab_code"]
    assert stored["branch"] == "IT"
    assert stored["section"] == "B"
    assert stored["domain"] == "github.com"
    assert stored["registrable_domain"] == "github.com"
    assert stored["url"] == "https://github.com/org/repo"


def test_health_state_transitions_and_tamper_clear(client, db_or_skip):
    """Verify stale -> healthy -> outdated_version -> tamper_suspected and admin tamper clear."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    create_user(email="fac@college.edu", name="Faculty", role="faculty", password=_PW)
    lab = create_lab(name="Health Lab", building="B2", room="201", actor_user=admin)
    dev, raw_key = register_device(
        hostname="HLTH-PC", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

    # Initially stale (no heartbeat yet).
    assert compute_device_health(find_device_by_id(dev["device_id"]))["health_state"] == "stale"

    # Heartbeat with 1.0.0 -> healthy.
    client.post(
        "/api/agent/heartbeat",
        json={"hostname": "HLTH-PC", "ip_address": "192.168.1.25", "username": "u1", "agent_version": "1.0.0"},
        headers=headers,
    )
    assert compute_device_health(find_device_by_id(dev["device_id"]))["health_state"] == "healthy"

    # Raise min_agent_version to 2.0.0 -> outdated_version.
    db_or_skip["settings"].update_one(
        {"key": "min_agent_version"},
        {"$set": {"key": "min_agent_version", "value": "2.0.0"}},
        upsert=True,
    )
    assert compute_device_health(find_device_by_id(dev["device_id"]))["health_state"] == "outdated_version"

    # lock_overridden event -> tamper_suspected.
    client.post(
        "/api/agent/event",
        json={"type": "lock_overridden", "detail": "Task Manager killed overlay", "timestamp": _utc_str()},
        headers=headers,
    )
    h_tamper = compute_device_health(find_device_by_id(dev["device_id"]))
    assert h_tamper["health_state"] == "tamper_suspected"
    assert "lock_overridden" in h_tamper["tamper_flags"]

    # Faculty cannot clear tamper flag (403).
    _login(client, "fac@college.edu")
    assert client.post(f"/devices/{dev['device_id']}/clear-tamper").status_code == 403
    client.post("/logout")

    # Admin clears tamper flag -> audit logged and tamper_flags cleared.
    _login(client, "admin@college.edu")
    clr = client.post(f"/devices/{dev['device_id']}/clear-tamper")
    assert clr.status_code == 302
    assert find_device_by_id(dev["device_id"])["tamper_suspected"] is False
    assert db_or_skip["audit_logs"].find_one({"action": "device_tamper_cleared", "target_id": dev["device_id"]}) is not None


def test_read_apis_pagination_permissions_ttl_and_explain(client, db_or_skip):
    """Verify activity/top/health read APIs, retention settings TTL, and index usage via explain."""
    ensure_indexes(db=db_or_skip)
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    lab = create_lab(name="Query Lab", building="B3", room="301", actor_user=admin)
    dev, raw_key = register_device(
        hostname="QRY-PC", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )
    headers = {"X-Device-Id": dev["device_id"], "X-Api-Key": raw_key}

    now = datetime.now(timezone.utc)
    samples = [
        {
            "timestamp": _utc_str(now - timedelta(seconds=i * 10)),
            "app_name": "code.exe" if i % 2 == 0 else "chrome.exe",
            "window_title": f"Window {i}",
            "domain": "docs.python.org" if i % 2 else None,
            "url": "https://docs.python.org/3/" if i % 2 else None,
            "interval_seconds": 10,
        }
        for i in range(5)
    ]
    client.post("/api/agent/activity", json={"samples": samples}, headers=headers)

    # Unauthenticated read API returns 401.
    assert client.get(f"/api/devices/{dev['device_id']}/activity").status_code == 401

    _login(client, "admin@college.edu")
    act_resp = client.get(f"/api/devices/{dev['device_id']}/activity?page=1&per_page=2")
    assert act_resp.status_code == 200
    act_data = act_resp.get_json()["data"]
    assert act_data["total"] == 5
    assert act_data["total_pages"] == 3
    assert len(act_data["items"]) == 2

    top_resp = client.get(f"/api/devices/{dev['device_id']}/top")
    assert top_resp.status_code == 200
    assert len(top_resp.get_json()["data"]["top_apps"]) == 2
    assert top_resp.get_json()["data"]["top_domains"][0]["domain"] == "python.org"

    health_resp = client.get(f"/api/devices/{dev['device_id']}/health")
    assert health_resp.status_code == 200
    assert health_resp.get_json()["data"]["queue_lag_seconds"] is not None

    # Update retention setting via /admin/settings and verify TTL index updated.
    bad_ret = client.post("/admin/settings", data={"activity_retention_days": "3", "min_agent_version": "1.0.0"})
    assert bad_ret.status_code == 400
    ok_ret = client.post("/admin/settings", data={"activity_retention_days": "45", "min_agent_version": "1.0.0"})
    assert ok_ret.status_code == 302

    idx_info = db_or_skip["activity"].index_information()
    assert idx_info["ttl_activity_timestamp"]["expireAfterSeconds"] == 45 * 86400
    assert "idx_activity_device_ts" in idx_info
    assert "idx_activity_lab_ts" in idx_info
    assert "idx_activity_domain_ts" in idx_info

    # Verify explain() uses IXSCAN on (device_id, timestamp).
    explain = db_or_skip["activity"].find({"device_id": dev["device_id"]}).sort("timestamp", -1).explain()
    plan_str = str(explain)
    assert "IXSCAN" in plan_str
