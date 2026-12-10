"""Phase 4 tests: role dashboards, 403 isolation, real-data API zeros, and local assets."""

from __future__ import annotations

import pytest
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


@pytest.mark.parametrize(
    "role,expected_path",
    [
        ("super_admin", "/admin/dashboard"),
        ("college_admin", "/admin/dashboard"),
        ("faculty", "/faculty/dashboard"),
        ("lab_admin", "/lab/dashboard"),
    ],
)
def test_dashboard_redirects_by_role_and_renders(client, db_or_skip, role, expected_path):
    """Each role redirects from /dashboard to its own dashboard and renders local assets."""
    email = f"{role}@college.edu"
    create_user(email=email, name=f"Test {role}", role=role, password=_PW)
    _login(client, email)

    redir = client.get("/dashboard")
    assert redir.status_code == 302
    assert redir.headers["Location"].endswith(expected_path)

    page = client.get(expected_path)
    assert page.status_code == 200
    assert b"/static/vendor/bootstrap/css/bootstrap.min.css" in page.data
    assert b"/static/css/app.css" in page.data
    assert b"https://cdn.jsdelivr.net" not in page.data


def test_wrong_role_dashboard_returns_403(client, db_or_skip):
    """Users attempting to open another role's dashboard receive 403 Forbidden."""
    create_user(email="fac@college.edu", name="Faculty", role="faculty", password=_PW)
    create_user(email="lab@college.edu", name="Lab Admin", role="lab_admin", password=_PW)
    create_user(email="col@college.edu", name="College Admin", role="college_admin", password=_PW)

    _login(client, "fac@college.edu")
    assert client.get("/admin/dashboard").status_code == 403
    assert client.get("/lab/dashboard").status_code == 403
    assert client.get("/api/dashboard/summary").status_code == 403
    client.post("/logout")

    _login(client, "lab@college.edu")
    assert client.get("/admin/dashboard").status_code == 403
    assert client.get("/faculty/dashboard").status_code == 403
    assert client.get("/api/dashboard/charts").status_code == 403
    client.post("/logout")

    _login(client, "col@college.edu")
    assert client.get("/faculty/dashboard").status_code == 403
    assert client.get("/lab/dashboard").status_code == 403


def test_dashboard_api_returns_real_zeros_and_requires_auth(client, db_or_skip):
    """Dashboard JSON API requires auth and returns real MongoDB counts (zeros on empty collections)."""
    assert client.get("/api/dashboard/summary").status_code == 401
    assert client.get("/api/dashboard/charts").status_code == 401

    create_user(email="admin@college.edu", name="Super Admin", role="super_admin", password=_PW)
    _login(client, "admin@college.edu")

    summary_resp = client.get("/api/dashboard/summary")
    assert summary_resp.status_code == 200
    summary_data = summary_resp.get_json()
    assert summary_data["ok"] is True
    assert summary_data["data"] == {
        "total_computers": 0,
        "online_computers": 0,
        "offline_computers": 0,
        "active_incidents": 0,
        "users_count": 1,
    }

    charts_resp = client.get("/api/dashboard/charts")
    assert charts_resp.status_code == 200
    charts_data = charts_resp.get_json()
    assert charts_data["ok"] is True
    assert len(charts_data["data"]["incidents_last_7_days"]["labels"]) == 7
    assert all(c == 0 for c in charts_data["data"]["incidents_last_7_days"]["counts"])
    assert charts_data["data"]["devices_by_lab"] == {"labels": [], "counts": []}
