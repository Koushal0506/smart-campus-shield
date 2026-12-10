"""Phase 29 server tests: failed close_tab audit logging and real-time admin alert."""

from __future__ import annotations

from datetime import datetime, timezone

from app.services.agent_service import record_command_result
from app.services.detection_service import add_restricted_domain, process_activity_batch
from app.services.device_service import register_device
from app.services.lab_service import create_lab
from app.services.user_service import create_user

_PW = "Phase29!StrongPass2026"


def test_failed_close_tab_logs_audit_and_emits_admin_alert(app, db_or_skip, monkeypatch):
    """When extension is unavailable, close_tab failure updates incident, writes audit log, and alerts admins."""
    emitted: list[tuple[str, dict, str]] = []
    monkeypatch.setattr(
        "app.extensions.socketio.emit",
        lambda event, payload, to="": emitted.append((event, payload, to)),
    )

    admin = create_user(email="p29_admin@college.edu", name="P29 Admin", role="super_admin", password=_PW)
    lab = create_lab(name="P29 Lab", building="B1", room="101", actor_user=admin)
    dev, _ = register_device(hostname="P29-PC1", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin)
    add_restricted_domain("p29-blocked.example.com", "game", db=db_or_skip)

    sample = {
        "device_id": dev["device_id"],
        "lab_code": lab["lab_code"],
        "branch": "CSE",
        "section": "A",
        "timestamp": datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc),
        "app_name": "chrome.exe",
        "window_title": "Game - Google Chrome",
        "domain": "p29-blocked.example.com",
        "registrable_domain": "p29-blocked.example.com",
        "interval_seconds": 10,
        "idempotency_key": "p29-evt-1",
    }
    created = process_activity_batch([sample], db=db_or_skip)
    assert len(created) == 1
    inc = created[0]
    cmd_id = inc["auto_command_id"]
    assert cmd_id is not None

    ok = record_command_result(
        dev["device_id"],
        cmd_id,
        {"status": "failed", "detail": "Chrome extension unavailable or did not confirm tab closure."},
    )
    assert ok is True

    updated = db_or_skip["incidents"].find_one({"_id": inc["_id"]})
    assert updated["auto_response_status"] == "failed"
    assert "unavailable" in updated["tab_close_result"].lower()
    assert db_or_skip["audit_logs"].find_one({"action": "auto_tab_close_failed", "target_id": dev["device_id"]}) is not None
    assert any(ev == "tab_response_update" and to == "admins" and p["status"] == "failed" for ev, p, to in emitted)
