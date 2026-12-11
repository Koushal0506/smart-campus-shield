"""Integration tests for Device Installation & Download Center, Enrollment Tokens, and Device APIs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.services.user_service import create_user


def _login_admin(client, db):
    user = create_user(
        email="admin.center@college.edu",
        name="Center Admin",
        role="super_admin",
        password="AdminStrong!Password123",
        must_change_password=False,
        db=db,
    )
    resp = client.post(
        "/login",
        data={"email": "admin.center@college.edu", "password": "AdminStrong!Password123"},
        follow_redirects=False,
    )
    assert resp.status_code in {200, 302}
    return user


def test_download_center_releases_and_real_download(client, db_or_skip) -> None:
    """Verify Download Center UI, /api/agent/releases/latest, and /api/agent/download return real files."""
    _login_admin(client, db_or_skip)

    page = client.get("/downloads-center")
    assert page.status_code == 200
    assert b"Downloads &amp; Installation Center" in page.data
    assert b"Connect a New Device" in page.data

    meta = client.get("/api/agent/releases/latest")
    assert meta.status_code == 200
    payload = meta.get_json()
    assert payload["ok"] is True
    assert payload["windows"] is not None
    assert payload["windows"]["file_size_bytes"] > 50000

    dl = client.get("/api/agent/download?platform=windows")
    assert dl.status_code == 200
    assert len(dl.data) == payload["windows"]["file_size_bytes"]
    assert db_or_skip["download_records"].count_documents({"platform": "windows"}) >= 1


def test_enrollment_token_lifecycle_device_enroll_and_heartbeat(client, db_or_skip) -> None:
    """Verify token generation, listing, revocation, valid/invalid device enrollment, and heartbeat."""
    db = db_or_skip
    _login_admin(client, db)
    db["labs"].insert_one({"lab_code": "LAB-9", "name": "LAB-9", "branch": "CSE", "section": "CS-3", "created_at": datetime.now(timezone.utc)})

    # 1. Generate short-lived admin enrollment token
    gen = client.post(
        "/api/devices/enrollment-tokens",
        json={"lab_code": "LAB-9", "branch": "CSE", "section": "CS-3", "ttl_hours": 12, "max_uses": 1},
    )
    assert gen.status_code == 201
    gdata = gen.get_json()
    assert gdata["ok"] is True
    assert gdata["token"].startswith("SC_ENROLL_")
    cred_id = gdata["credential_id"]

    # 2. List tokens without exposing plaintext secret
    lst = client.get("/api/devices/enrollment-tokens")
    assert lst.status_code == 200
    tokens = lst.get_json()["tokens"]
    assert any(t["credential_id"] == cred_id and t["status"] == "active" for t in tokens)
    assert gdata["token"] not in lst.get_data(as_text=True)

    # 3. Enroll second Windows PC with valid token
    enr = client.post(
        "/api/devices/enroll",
        json={"enrollment_token": gdata["token"], "hostname": "LAB9-WIN-PC2", "os_platform": "windows"},
    )
    assert enr.status_code == 201
    edata = enr.get_json()
    assert edata["ok"] is True
    dev_id = edata["device_id"]
    api_key = edata["api_key"]

    # 4. Heartbeat updates device online status & /api/devices reflects it
    hb = client.post(
        "/api/agent/heartbeat",
        headers={"X-Device-ID": dev_id, "X-API-Key": api_key},
        json={"hostname": "LAB9-WIN-PC2", "ip_address": "10.0.0.42", "username": "labuser", "agent_version": "0.2.0-phase2"},
    )
    assert hb.status_code == 200

    devs = client.get("/api/devices")
    assert devs.status_code == 200
    found = next(d for d in devs.get_json()["devices"] if d["device_id"] == dev_id)
    assert found["status"] == "online"
    assert found["lab_code"] == "LAB-9"

    det_api = client.get(f"/api/devices/{dev_id}")
    assert det_api.status_code == 200
    assert det_api.get_json()["device"]["enrollment_info"]["credential_id"] == cred_id

    det_page = client.get(f"/devices/{dev_id}")
    assert det_page.status_code == 200
    assert b"Enrollment Information" in det_page.data

    # 5. Reusing exhausted 1-use token must fail (401)
    re_enr = client.post(
        "/api/devices/enroll",
        json={"enrollment_token": gdata["token"], "hostname": "LAB9-WIN-PC3", "os_platform": "windows"},
    )
    assert re_enr.status_code == 401

    # 6. Create another token, revoke it, and verify enrollment fails (401)
    gen2 = client.post("/api/devices/enrollment-tokens", json={"lab_code": "LAB-9", "ttl_hours": 1, "max_uses": 1})
    assert gen2.status_code == 201
    tok2 = gen2.get_json()["token"]
    cid2 = gen2.get_json()["credential_id"]
    rev = client.delete(f"/api/devices/enrollment-tokens/{cid2}")
    assert rev.status_code == 200
    assert rev.get_json()["status"] == "revoked"
    bad_enr = client.post("/api/devices/enroll", json={"enrollment_token": tok2, "hostname": "PC-REVOKED"})
    assert bad_enr.status_code == 401

    # 7. Expired token must fail (401)
    gen3 = client.post("/api/devices/enrollment-tokens", json={"lab_code": "LAB-9", "ttl_hours": 1, "max_uses": 1})
    tok3 = gen3.get_json()["token"]
    cid3 = gen3.get_json()["credential_id"]
    db["enrollment_credentials"].update_one(
        {"credential_id": cid3},
        {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(minutes=5)}},
    )
    exp_enr = client.post("/api/devices/enroll", json={"enrollment_token": tok3, "hostname": "PC-EXPIRED"})
    assert exp_enr.status_code == 401
