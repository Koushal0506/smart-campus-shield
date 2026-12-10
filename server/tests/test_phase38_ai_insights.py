"""Tests for Phase 38: Dashboard AI Insights, RBAC scoping, and available/unavailable providers."""

from datetime import datetime, timezone
from types import SimpleNamespace

from app.ai.gemini_provider import GeminiProvider
from app.ai.groq_provider import GroqProvider
from app.ai.orchestrator import AIOrchestrator
from app.services.dashboard_service import get_ai_insights


def test_ai_insights_admin_vs_faculty_scoping_and_provider_availability(db_or_skip):
    now = datetime.now(timezone.utc)
    fac_user_id = db_or_skip["users"].insert_one(
        {
            "email": "fac38@college.edu",
            "name": "Faculty 38",
            "role": "faculty",
            "password_hash": "placeholder",
            "is_active": True,
            "created_at": now,
        }
    ).inserted_id
    other_user_id = db_or_skip["users"].insert_one(
        {
            "email": "other38@college.edu",
            "name": "Other 38",
            "role": "faculty",
            "password_hash": "placeholder",
            "is_active": True,
            "created_at": now,
        }
    ).inserted_id

    db_or_skip["incidents"].insert_many(
        [
            {
                "device_id": "SCS-F1",
                "lab_code": "LAB-1",
                "category": "game",
                "source": "ai",
                "ml_confidence": 0.9,
                "anomaly_score": 0.4,
                "risk_score": 80,
                "status": "open",
                "assigned_to": fac_user_id,
                "ai_explanation": "Faculty-scoped AI explanation.",
                "ai_next_steps": "Issue warning.",
                "ai_explanation_provider": "groq",
                "ai_explanation_status": "generated",
                "created_at": now,
                "updated_at": now,
            },
            {
                "device_id": "SCS-O1",
                "lab_code": "LAB-2",
                "category": "proxy_vpn",
                "source": "rule",
                "ml_confidence": 0.0,
                "anomaly_score": 0.0,
                "risk_score": 92,
                "status": "open",
                "assigned_to": other_user_id,
                "ai_explanation": "Other-faculty incident.",
                "ai_explanation_provider": "none",
                "ai_explanation_status": "failed",
                "created_at": now,
                "updated_at": now,
            },
        ]
    )
    db_or_skip["audit_logs"].insert_one(
        {"action": "report_exported_pdf", "target": "weekly", "created_at": now}
    )

    # Available Gemini + Unavailable Groq
    orch_avail = AIOrchestrator(
        gemini_provider=GeminiProvider(api_key="AIza_dummy", client_factory=lambda *a, **kw: SimpleNamespace()),
        groq_provider=GroqProvider(api_key=""),
    )
    admin_insights = get_ai_insights(
        {"_id": other_user_id, "role": "college_admin"},
        db=db_or_skip,
        orchestrator=orch_avail,
    )
    assert admin_insights["is_admin"] is True
    assert admin_insights["risk_distribution"]["high"] == 1
    assert admin_insights["risk_distribution"]["critical"] == 1
    assert admin_insights["anomaly_stats"]["flagged_count"] == 1
    assert admin_insights["providers"]["gemini"]["available"] is True
    assert admin_insights["providers"]["groq"]["available"] is False
    assert len(admin_insights["report_history"]) == 1
    assert len(admin_insights["processing_errors"]) == 1

    # Faculty sees ONLY their own scoped incident, no admin report_history/processing_errors
    fac_insights = get_ai_insights(
        {"_id": fac_user_id, "role": "faculty"},
        db=db_or_skip,
        orchestrator=orch_avail,
    )
    assert fac_insights["is_admin"] is False
    assert len(fac_insights["recent_explanations"]) == 1
    assert fac_insights["recent_explanations"][0]["device_id"] == "SCS-F1"
    assert fac_insights["report_history"] == []
    assert fac_insights["processing_errors"] == []

    # Both unavailable
    orch_avail.set_provider_enabled("gemini", False)
    unavail = get_ai_insights(
        {"_id": other_user_id, "role": "college_admin"},
        db=db_or_skip,
        orchestrator=orch_avail,
    )
    assert unavail["providers"]["gemini"]["available"] is False
    assert unavail["providers"]["groq"]["available"] is False


def test_dashboard_ai_insights_routes_and_rbac(client, db_or_skip):
    now = datetime.now(timezone.utc)
    adm_id = db_or_skip["users"].insert_one(
        {
            "email": "adm38@college.edu",
            "name": "Admin 38",
            "role": "super_admin",
            "password_hash": "placeholder",
            "is_active": True,
            "must_change_password": False,
            "created_at": now,
        }
    ).inserted_id
    lab_id = db_or_skip["users"].insert_one(
        {
            "email": "lab38@college.edu",
            "name": "Lab 38",
            "role": "lab_admin",
            "password_hash": "placeholder",
            "is_active": True,
            "must_change_password": False,
            "created_at": now,
        }
    ).inserted_id

    # Lab admin -> 403 on /api/dashboard/ai-insights
    with client.session_transaction() as sess:
        sess["user_id"] = str(lab_id)
        sess["role"] = "lab_admin"
        sess["last_active_ts"] = now.timestamp()
    denied = client.get("/api/dashboard/ai-insights")
    assert denied.status_code == 403

    # Super admin -> 200 on /api/dashboard/ai-insights and /admin/dashboard renders AI Insights
    with client.session_transaction() as sess:
        sess["user_id"] = str(adm_id)
        sess["role"] = "super_admin"
        sess["last_active_ts"] = now.timestamp()
    api_ok = client.get("/api/dashboard/ai-insights")
    assert api_ok.status_code == 200
    assert api_ok.get_json()["ok"] is True

    page = client.get("/admin/dashboard")
    assert page.status_code == 200
    assert b"AI Insights" in page.data
    assert b"AI-Generated / Advisory" in page.data
