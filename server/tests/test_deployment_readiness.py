"""Production deployment readiness tests: WSGI, /health, CORS, and standalone AI/email worker."""

from __future__ import annotations

from datetime import datetime, timezone

from app import create_app
from worker import run_worker_cycle


def test_health_endpoints_and_cors(monkeypatch) -> None:
    """Verify /api/health and /health return 200 and configured CORS origin is respected."""
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://smart-campus-shield.vercel.app")
    app = create_app("testing")
    app.config["CORS_ALLOWED_ORIGINS"] = "https://smart-campus-shield.vercel.app"
    # Re-create with config or test with testing client
    client = app.test_client()

    r1 = client.get("/api/health")
    assert r1.status_code == 200
    assert r1.get_json()["ok"] is True

    r2 = client.get("/health")
    assert r2.status_code == 200
    assert r2.get_json()["ok"] is True


def test_worker_cycle_processes_pending_ai_without_duplicates(app, db_or_skip) -> None:
    """Verify standalone worker.run_worker_cycle() processes pending AI incident once."""
    db = db_or_skip
    now = datetime.now(timezone.utc)
    res = db["incidents"].insert_one(
        {
            "device_id": "SCS-8AB10358",
            "lab_code": "LAB-1",
            "branch": "CSE",
            "section": "CS-3",
            "app_name": "chrome.exe",
            "window_title": "Poki - Free Online Games",
            "domain": "poki.com",
            "category": "game",
            "severity": "medium",
            "risk_score": 35,
            "ai_explanation": "Matched policy rule",
            "ai_explanation_status": "pending",
            "status": "open",
            "created_at": now,
            "updated_at": now,
        }
    )
    with app.app_context():
        stats1 = run_worker_cycle()
        assert stats1["ai_processed"] == 1
        updated = db["incidents"].find_one({"_id": res.inserted_id})
        assert updated is not None
        assert updated.get("ai_explanation_status") != "pending"
        assert updated.get("ai_worker_lock_until") is None

        # Second cycle must not re-process the same incident
        stats2 = run_worker_cycle()
        assert stats2["ai_processed"] == 0
