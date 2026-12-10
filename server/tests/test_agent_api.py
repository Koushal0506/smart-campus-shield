"""Phase 6 tests: Agent API Contract v2 endpoints, auth, validation, idempotency."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pytest

from app import create_app
from app.config import TestingConfig
from app.extensions import mongo
from app.models.db import get_db, ping_db
from app.models.device import create_device_record, find_device_by_id


def _utc_str(dt: datetime | None = None) -> str:
    target = dt or datetime.now(timezone.utc)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


def _auth_headers(device_id: str = "DEV-LAB3-01", api_key: str = "raw-secret-device-key-01") -> dict[str, str]:
    return {"X-Device-Id": device_id, "X-Api-Key": api_key}


def test_agent_auth_failures_and_deactivated_device(client, db_or_skip):
    """Missing, wrong, inactive, or deleted device credentials return generic 401."""
    create_device_record(device_id="DEV-LAB3-01", raw_api_key="valid-key-1", lab_code="LAB3", status="active")
    create_device_record(device_id="DEV-INACTIVE", raw_api_key="valid-key-2", lab_code="LAB3", status="revoked")
    create_device_record(device_id="DEV-DELETED", raw_api_key="valid-key-3", lab_code="LAB3", status="active")
    db_or_skip["devices"].update_one({"device_id": "DEV-DELETED"}, {"$set": {"is_deleted": True}})

    body = {"hostname": "PC1", "ip_address": "192.168.1.10", "username": "stu1", "agent_version": "1.0.0"}

    r_missing = client.post("/api/agent/heartbeat", json=body)
    r_bad_id = client.post("/api/agent/heartbeat", json=body, headers=_auth_headers("UNKNOWN", "valid-key-1"))
    r_bad_key = client.post("/api/agent/heartbeat", json=body, headers=_auth_headers("DEV-LAB3-01", "wrong-key"))
    r_inactive = client.post("/api/agent/heartbeat", json=body, headers=_auth_headers("DEV-INACTIVE", "valid-key-2"))
    r_deleted = client.post("/api/agent/heartbeat", json=body, headers=_auth_headers("DEV-DELETED", "valid-key-3"))

    for resp in (r_missing, r_bad_id, r_bad_key, r_inactive, r_deleted):
        assert resp.status_code == 401
        data = resp.get_json()
        assert data == {"ok": False, "error": "Invalid or inactive device credentials."}


def test_agent_api_csrf_exempt_while_web_csrf_enforced(monkeypatch):
    """Agent API routes are CSRF-exempt when WTF_CSRF_ENABLED=True, while /login still rejects missing CSRF."""
    monkeypatch.setattr(TestingConfig, "WTF_CSRF_ENABLED", True)
    app = create_app("testing")
    if not ping_db():
        mongo.close()
        pytest.skip("MongoDB not reachable.")

    try:
        db = get_db()
        for name in db.list_collection_names():
            db.drop_collection(name)
        create_device_record(device_id="DEV-CSRF-01", raw_api_key="csrf-key-1", lab_code="LAB1")

        c = app.test_client()
        # Web login without CSRF still returns 400.
        assert c.post("/login", data={"email": "a@b.com", "password": "x"}).status_code == 400
        # Agent heartbeat without CSRF token succeeds with valid API key.
        hb = c.post(
            "/api/agent/heartbeat",
            json={"hostname": "PC1", "ip_address": "192.168.1.2", "username": "u1", "agent_version": "1.0.0"},
            headers=_auth_headers("DEV-CSRF-01", "csrf-key-1"),
        )
        assert hb.status_code == 200
    finally:
        if ping_db():
            db = get_db()
            for name in db.list_collection_names():
                db.drop_collection(name)
        mongo.close()


def test_heartbeat_contract_response_and_validation(client, db_or_skip):
    """Heartbeat returns exact Contract v2 fields and rejects invalid IPs or types."""
    create_device_record(device_id="DEV-HB-01", raw_api_key="hb-key", lab_code="LAB1")
    headers = _auth_headers("DEV-HB-01", "hb-key")

    ok_resp = client.post(
        "/api/agent/heartbeat",
        json={"hostname": "LAB1-PC01", "ip_address": "192.168.1.15", "username": "s1", "agent_version": "1.0.0"},
        headers=headers,
    )
    assert ok_resp.status_code == 200
    data = ok_resp.get_json()
    assert set(data.keys()) == {"ok", "server_time", "settings"}
    assert data["ok"] is True
    assert data["server_time"].endswith("Z")
    assert set(data["settings"].keys()) == {"sample_interval_seconds", "command_poll_seconds", "notice_text"}
    assert data["settings"]["sample_interval_seconds"] == 10
    assert data["settings"]["command_poll_seconds"] == 5

    bad_ip = client.post(
        "/api/agent/heartbeat",
        json={"hostname": "LAB1-PC01", "ip_address": "999.999.1.1", "username": "s1", "agent_version": "1.0.0"},
        headers=headers,
    )
    assert bad_ip.status_code == 400
    assert bad_ip.get_json()["ok"] is False


def test_activity_validation_query_stripping_and_batch_limit(client, db_or_skip):
    """Activity endpoint strips query strings, truncates titles, and rejects >100 samples or bad timestamps."""
    create_device_record(device_id="DEV-ACT-01", raw_api_key="act-key", lab_code="LAB2")
    headers = _auth_headers("DEV-ACT-01", "act-key")

    valid_sample = {
        "timestamp": _utc_str(),
        "app_name": "chrome.exe",
        "window_title": "A" * 300,
        "domain": "docs.python.org",
        "url": "https://docs.python.org/3/search.html?q=secret_token#frag",
        "interval_seconds": 10,
    }
    resp = client.post("/api/agent/activity", json={"samples": [valid_sample]}, headers=headers)
    assert resp.status_code == 200
    assert resp.get_json() == {"ok": True, "accepted": 1}

    stored = db_or_skip["activity"].find_one({"device_id": "DEV-ACT-01"})
    assert stored["url"] == "https://docs.python.org/3/search.html"
    assert len(stored["window_title"]) == 200

    # Oversized batch (> 100) rejected with 400.
    oversized = client.post("/api/agent/activity", json={"samples": [valid_sample] * 101}, headers=headers)
    assert oversized.status_code == 400

    # Far-future timestamp rejected.
    future_sample = {**valid_sample, "timestamp": _utc_str(datetime.now(timezone.utc) + timedelta(hours=2))}
    assert client.post("/api/agent/activity", json={"samples": [future_sample]}, headers=headers).status_code == 400

    # Too-old timestamp rejected.
    old_sample = {**valid_sample, "timestamp": _utc_str(datetime.now(timezone.utc) - timedelta(days=45))}
    assert client.post("/api/agent/activity", json={"samples": [old_sample]}, headers=headers).status_code == 400

    # Bool or out-of-range interval_seconds rejected.
    bad_interval = {**valid_sample, "interval_seconds": True}
    assert client.post("/api/agent/activity", json={"samples": [bad_interval]}, headers=headers).status_code == 400


def test_agent_event_and_tamper_flag(client, db_or_skip):
    """Event endpoint validates allowed types and sets tamper_suspected on device."""
    create_device_record(device_id="DEV-EVT-01", raw_api_key="evt-key", lab_code="LAB2")
    headers = _auth_headers("DEV-EVT-01", "evt-key")

    bad_evt = client.post(
        "/api/agent/event",
        json={"type": "arbitrary_event", "detail": "nope", "timestamp": _utc_str()},
        headers=headers,
    )
    assert bad_evt.status_code == 400

    ok_evt = client.post(
        "/api/agent/event",
        json={"type": "tamper_suspected", "detail": "Agent process killed externally.", "timestamp": _utc_str()},
        headers=headers,
    )
    assert ok_evt.status_code == 200
    assert ok_evt.get_json() == {"ok": True}

    dev = find_device_by_id("DEV-EVT-01")
    assert dev["tamper_suspected"] is True


def test_commands_poll_delivery_idempotency_and_cross_device_rejection(client, db_or_skip):
    """Commands endpoint delivers pending non-expired commands; result is idempotent and device-scoped."""
    create_device_record(device_id="DEV-CMD-1", raw_api_key="cmd-key-1", lab_code="LAB1")
    create_device_record(device_id="DEV-CMD-2", raw_api_key="cmd-key-2", lab_code="LAB1")

    now = datetime.now(timezone.utc)
    db_or_skip["commands"].insert_many(
        [
            {
                "command_id": "cmd_pending_1",
                "device_id": "DEV-CMD-1",
                "type": "warn",
                "params": {"message": "Close game"},
                "status": "pending",
                "created_at": now,
                "expires_at": now + timedelta(minutes=5),
            },
            {
                "command_id": "cmd_expired_1",
                "device_id": "DEV-CMD-1",
                "type": "lock",
                "params": {"duration_minutes": 5},
                "status": "pending",
                "created_at": now - timedelta(minutes=10),
                "expires_at": now - timedelta(minutes=1),
            },
            {
                "command_id": "cmd_other_dev",
                "device_id": "DEV-CMD-2",
                "type": "unlock",
                "params": {},
                "status": "pending",
                "created_at": now,
                "expires_at": now + timedelta(minutes=5),
            },
        ]
    )

    h1 = _auth_headers("DEV-CMD-1", "cmd-key-1")
    poll_1 = client.get("/api/agent/commands", headers=h1)
    assert poll_1.status_code == 200
    assert poll_1.get_json() == {
        "ok": True,
        "commands": [{"command_id": "cmd_pending_1", "type": "warn", "params": {"message": "Close game"}}],
    }

    # Second poll returns empty because cmd_pending_1 is now 'delivered'.
    poll_2 = client.get("/api/agent/commands", headers=h1)
    assert poll_2.status_code == 200
    assert poll_2.get_json() == {"ok": True, "commands": []}

    # Cross-device result submission is rejected with 404.
    cross = client.post(
        "/api/agent/commands/cmd_other_dev/result",
        json={"status": "done", "detail": "Tried another device command"},
        headers=h1,
    )
    assert cross.status_code == 404
    assert cross.get_json()["ok"] is False

    # Valid result + idempotent repeat both return 200 {"ok": true}.
    res1 = client.post(
        "/api/agent/commands/cmd_pending_1/result",
        json={"status": "done", "detail": "Displayed warning"},
        headers=h1,
    )
    assert res1.status_code == 200
    assert res1.get_json() == {"ok": True}

    res_repeat = client.post(
        "/api/agent/commands/cmd_pending_1/result",
        json={"status": "failed", "detail": "Repeat should not overwrite"},
        headers=h1,
    )
    assert res_repeat.status_code == 200
    assert res_repeat.get_json() == {"ok": True}
    cmd_doc = db_or_skip["commands"].find_one({"command_id": "cmd_pending_1"})
    assert cmd_doc["status"] == "done"
