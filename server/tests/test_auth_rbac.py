"""Phase 3 tests: authentication, password policy, lockout, CSRF, rate limit, RBAC, NoSQL defense."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import pytest

from app import create_app
from app.config import ProductionConfig
from app.extensions import mongo
from app.models.db import get_db, ping_db
from app.models.user import find_user_by_email, update_user_fields
from app.security.validators import ValidationError, is_safe_next_url
from app.services.user_service import create_user, validate_password_policy

_STRONG_PW = "Campus@Shield2026!"


def _clean_db_if_up():
    if ping_db():
        db = get_db()
        for name in db.list_collection_names():
            db.drop_collection(name)


def test_password_policy_rejects_weak_and_identity_passwords():
    """Password policy enforces length, complexity, common list, and email/name checks."""
    with pytest.raises(ValidationError):
        validate_password_policy("Short1!a")
    with pytest.raises(ValidationError):
        validate_password_policy("alllowercase123!")
    with pytest.raises(ValidationError):
        validate_password_policy("ALLUPPERCASE123!")
    with pytest.raises(ValidationError):
        validate_password_policy("NoDigitsHere!abc")
    with pytest.raises(ValidationError):
        validate_password_policy("NoSymbolHere1234")
    with pytest.raises(ValidationError):
        validate_password_policy("Password123!")
    with pytest.raises(ValidationError):
        validate_password_policy("Admin123456!", email="admin123456!@college.edu")
    with pytest.raises(ValidationError):
        validate_password_policy("User@Name2026", email="u@college.edu", name="User@Name2026")
    assert validate_password_policy(_STRONG_PW, email="a@b.com", name="Alice") == _STRONG_PW


@pytest.mark.parametrize(
    "candidate,expected",
    [
        ("/admin/users", True),
        ("/change-password?ok=1", True),
        ("//evil.com/phish", False),
        ("/\\evil.com", False),
        ("https://evil.com/login", False),
        ("http://127.0.0.1/admin", False),
        ("", False),
    ],
)
def test_open_redirect_protection(candidate, expected):
    """is_safe_next_url allows only same-site relative paths."""
    assert is_safe_next_url(candidate) is expected


def test_cookie_flags_defaults_and_production():
    """Session cookies enforce HttpOnly, SameSite=Lax, and Secure in ProductionConfig."""
    app = create_app("testing")
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert ProductionConfig.SESSION_COOKIE_SECURE is True


def test_login_success_failure_generic_message_and_nosql_injection(client, db_or_skip):
    """Verify login flow, generic error parity, and rejection of NoSQL dict payloads."""
    create_user(email="faculty1@college.edu", name="Faculty One", role="faculty", password=_STRONG_PW)

    # Unknown user returns generic message.
    r_unknown = client.post(
        "/login",
        data={"email": "nobody@college.edu", "password": _STRONG_PW},
    )
    assert r_unknown.status_code == 401
    assert b"Invalid email or password." in r_unknown.data

    # Wrong password returns identical generic message.
    r_wrong = client.post(
        "/login",
        data={"email": "faculty1@college.edu", "password": "WrongPassword@999"},
    )
    assert r_wrong.status_code == 401
    assert b"Invalid email or password." in r_wrong.data

    # NoSQL injection payload via JSON is rejected with 400.
    r_nosql = client.post(
        "/login",
        json={"email": {"$ne": ""}, "password": {"$ne": ""}},
    )
    assert r_nosql.status_code == 400
    assert r_nosql.get_json()["ok"] is False

    # Valid login succeeds and sets session cookie.
    r_ok = client.post(
        "/login",
        data={"email": "faculty1@college.edu", "password": _STRONG_PW},
    )
    assert r_ok.status_code == 302


def test_account_lockout_and_expiry(client, db_or_skip):
    """5 consecutive failed logins lock the account; expiry allows login and resets counter."""
    create_user(email="locktest@college.edu", name="Lock Test", role="faculty", password=_STRONG_PW)

    for _ in range(5):
        resp = client.post(
            "/login",
            data={"email": "locktest@college.edu", "password": "WrongPassword@999"},
        )
        assert resp.status_code == 401

    user = find_user_by_email("locktest@college.edu")
    assert user["failed_login_count"] == 5
    assert user["locked_until"] is not None

    # Even with the correct password, locked account rejects login.
    resp_locked = client.post(
        "/login",
        data={"email": "locktest@college.edu", "password": _STRONG_PW},
    )
    assert resp_locked.status_code == 401

    # Simulate lockout expiration in the past.
    update_user_fields(
        user["_id"],
        {"locked_until": datetime.now(timezone.utc) - timedelta(minutes=1)},
    )
    resp_unlocked = client.post(
        "/login",
        data={"email": "locktest@college.edu", "password": _STRONG_PW},
    )
    assert resp_unlocked.status_code == 302
    refreshed = find_user_by_email("locktest@college.edu")
    assert refreshed["failed_login_count"] == 0
    assert refreshed["locked_until"] is None


def test_rbac_403_per_role_and_college_admin_boundary(client, db_or_skip):
    """Faculty and Lab Admin receive 403 on admin user routes; College Admin cannot create Super Admin."""
    create_user(email="fac@college.edu", name="Faculty User", role="faculty", password=_STRONG_PW)
    create_user(email="lab@college.edu", name="Lab Admin", role="lab_admin", password=_STRONG_PW)
    create_user(email="col@college.edu", name="College Admin", role="college_admin", password=_STRONG_PW)

    # Faculty tries crafted GET and POST to /admin/users -> 403.
    client.post("/login", data={"email": "fac@college.edu", "password": _STRONG_PW})
    assert client.get("/admin/users").status_code == 403
    assert client.post("/admin/users", data={"email": "x@y.com"}).status_code == 403
    client.post("/logout")

    # Lab Admin tries /admin/users -> 403.
    client.post("/login", data={"email": "lab@college.edu", "password": _STRONG_PW})
    assert client.get("/admin/users").status_code == 403
    client.post("/logout")

    # College Admin can view /admin/users (200), but cannot create super_admin (403).
    client.post("/login", data={"email": "col@college.edu", "password": _STRONG_PW})
    assert client.get("/admin/users").status_code == 200
    resp_escalate = client.post(
        "/admin/users",
        data={
            "name": "Rogue Super",
            "email": "rogue@college.edu",
            "role": "super_admin",
            "password": _STRONG_PW,
        },
    )
    assert resp_escalate.status_code == 403


def test_csrf_rejection_and_rate_limit_429(monkeypatch):
    """Verify CSRF rejection when enabled and 429 rate limit on POST /login."""
    from app.config import TestingConfig
    from app.extensions import limiter

    monkeypatch.setattr(TestingConfig, "WTF_CSRF_ENABLED", True)
    monkeypatch.setattr(TestingConfig, "RATELIMIT_ENABLED", True)
    monkeypatch.setattr(limiter, "enabled", True)
    app = create_app("testing")
    if not ping_db():
        mongo.close()
        pytest.skip("MongoDB is not reachable; skipping CSRF/rate-limit integration test.")

    _clean_db_if_up()
    try:
        test_client = app.test_client()

        # POST without CSRF token must fail with 400.
        no_csrf = test_client.post(
            "/login",
            data={"email": "a@college.edu", "password": "SomePassword@123"},
        )
        assert no_csrf.status_code == 400

        # Extract valid CSRF token from GET /login and hit rate limit (10/min).
        page = test_client.get("/login")
        match = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
        assert match is not None
        token = match.group(1).decode("utf-8")

        statuses = []
        for _ in range(11):
            r = test_client.post(
                "/login",
                data={"csrf_token": token, "email": "a@college.edu", "password": "SomePassword@123"},
            )
            statuses.append(r.status_code)
        assert 429 in statuses
    finally:
        _clean_db_if_up()
        mongo.close()


def test_create_super_admin_cli_refuses_second(app, db_or_skip, monkeypatch):
    """flask create-super-admin creates the first super_admin and refuses a second."""
    runner = app.test_cli_runner()
    passwords = iter([_STRONG_PW, _STRONG_PW])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(passwords))

    first = runner.invoke(
        args=["create-super-admin"],
        input="super@college.edu\nSuper Admin\n",
    )
    assert first.exit_code == 0
    assert "Created super_admin" in first.output

    second = runner.invoke(args=["create-super-admin"])
    assert second.exit_code != 0
    assert "already exists" in second.output
