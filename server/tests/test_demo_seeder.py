"""Tests for the CLI-only Demo Users and Demo Data Seeder."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock
import pytest

from app.services.demo_service import (
    DEMO_COLLECTIONS,
    DemoSafetyError,
    clear_demo_data,
    get_demo_status,
    seed_demo_data,
)
from app.services.device_service import register_device
from app.services.lab_service import create_lab
from app.services.user_service import create_user

_REAL_PW = "RealAdmin!Strong2026"


def test_demo_refuses_in_production_and_non_allowlisted_db(app, db_or_skip, monkeypatch, tmp_path):
    """seed-demo and clear-demo must refuse in production and on non-dev/demo/test DB names."""
    monkeypatch.setenv("FLASK_ENV", "production")
    with pytest.raises(DemoSafetyError, match="production"):
        seed_demo_data(credentials_path=tmp_path / "creds.txt", db=db_or_skip)
    with pytest.raises(DemoSafetyError, match="production"):
        clear_demo_data(db=db_or_skip)

    monkeypatch.setenv("FLASK_ENV", "development")
    fake_prod_db = MagicMock()
    fake_prod_db.name = "smart_campus_shield"
    with pytest.raises(DemoSafetyError, match="does not end with"):
        seed_demo_data(credentials_path=tmp_path / "creds.txt", db=fake_prod_db)


def test_demo_seed_idempotency_reset_tagging_pipeline_and_clear(app, client, db_or_skip, tmp_path):
    """Verify full seed -> real pipeline counts -> UI banner/badges -> reset -> clear preserves real data."""
    with app.app_context():
        _run_demo_seed_e2e(client, db_or_skip, tmp_path)


def _run_demo_seed_e2e(client, db_or_skip, tmp_path):
    # Create a real non-demo user, lab, and device first.
    real_admin = create_user(
        email="realadmin@college.edu",
        name="Real Admin",
        role="super_admin",
        password=_REAL_PW,
    )
    real_lab = create_lab(
        name="Real Permanent Lab",
        building="Main",
        room="001",
        actor_user=real_admin,
    )
    real_dev, _ = register_device(
        hostname="REAL-PC-01",
        lab_code=real_lab["lab_code"],
        branch="CSE",
        section="A",
        actor_user=real_admin,
    )

    cred_path = tmp_path / "demo_credentials.txt"
    result = seed_demo_data(seed=42, credentials_path=cred_path, db=db_or_skip)

    # All 4 roles created, passwords hashed with Argon2id (never plaintext in DB), credentials file written.
    roles_created = {u["role"] for u in result["users"]}
    assert roles_created == {"super_admin", "college_admin", "faculty", "lab_admin"}
    assert len(result["printable_devices"]) == 3
    assert cred_path.exists()
    cred_text = cred_path.read_text(encoding="utf-8")
    assert "SCS-" in cred_text

    for u_info in result["users"]:
        db_user = db_or_skip["users"].find_one({"email": u_info["email"]})
        assert db_user is not None
        assert db_user["is_demo"] is True
        assert db_user["demo_batch_id"] == result["batch_id"]
        assert db_user["password_hash"].startswith("$argon2id$")
        assert u_info["password"] not in str(db_user)

    # Real pipeline scenario verification: 150s -> 1 incident, 100s -> 0 incidents.
    sc_map = {s["scenario"]: s for s in result["scenarios"]}
    assert sc_map["game_150s_1"]["actual"] == 1
    assert sc_map["game_150s_2"]["actual"] == 1
    assert sc_map["game_150s_3"]["actual"] == 1
    assert sc_map["game_100s_below_threshold"]["actual"] == 0
    assert sc_map["social_150s"]["actual"] == 1
    assert sc_map["off_hours_150s"]["actual"] == 1
    assert sc_map["proxy_vpn_150s"]["actual"] == 1

    # Idempotency: second run without --reset must refuse.
    with pytest.raises(DemoSafetyError, match="already present"):
        seed_demo_data(credentials_path=cred_path, db=db_or_skip)

    # UI banner, row DEMO badges, and report notice visible when demo data exists.
    demo_admin = next(u for u in result["users"] if u["role"] == "super_admin")
    login_page = client.get("/login")
    # Extract CSRF token from login page.
    html = login_page.get_data(as_text=True)
    token = html.split('name="csrf_token" value="')[1].split('"')[0]
    resp = client.post(
        "/login",
        data={"email": demo_admin["email"], "password": demo_admin["password"], "csrf_token": token},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"DEMO DATA PRESENT" in resp.data

    dev_page = client.get("/devices")
    assert b"DEMO" in dev_page.data
    rep_page = client.get("/reports?type=weekly")
    assert b"Contains demo data" in rep_page.data

    # --reset clears and reseeds cleanly.
    result2 = seed_demo_data(reset=True, seed=99, credentials_path=cred_path, db=db_or_skip)
    assert result2["batch_id"] != result["batch_id"]

    # clear-demo deletes ONLY demo docs and leaves real user/lab/device intact.
    cleared = clear_demo_data(db=db_or_skip)
    assert cleared["total_deleted"] > 0
    status_after = get_demo_status(db=db_or_skip)
    assert status_after["present"] is False
    assert status_after["total"] == 0
    for col in DEMO_COLLECTIONS:
        assert db_or_skip[col].count_documents({"is_demo": True}) == 0

    assert db_or_skip["users"].find_one({"email": "realadmin@college.edu"}) is not None
    assert db_or_skip["labs"].find_one({"lab_code": real_lab["lab_code"]}) is not None
    assert db_or_skip["devices"].find_one({"device_id": real_dev["device_id"]}) is not None

    # Banner hidden after clear-demo when logged in as real admin.
    client.post("/logout", data={"csrf_token": client.get("/login").get_data(as_text=True).split('name="csrf_token" value="')[1].split('"')[0]})
    login_html2 = client.get("/login").get_data(as_text=True)
    tok2 = login_html2.split('name="csrf_token" value="')[1].split('"')[0]
    real_dash = client.post(
        "/login",
        data={"email": "realadmin@college.edu", "password": _REAL_PW, "csrf_token": tok2},
        follow_redirects=True,
    )
    assert b"DEMO DATA PRESENT" not in real_dash.data
