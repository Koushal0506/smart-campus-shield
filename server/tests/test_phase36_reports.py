"""Tests for Phase 36: AI-powered report generation, DB accuracy, PDF export, and fallback."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.ai.gemini_provider import GeminiProvider
from app.ai.orchestrator import AIOrchestrator
from app.services.report_service import attach_ai_report_summary, build_report_pdf, generate_report_data


def test_report_accuracy_against_real_mongodb_records(db_or_skip):
    now = datetime.now(timezone.utc)
    db_or_skip["incidents"].insert_many(
        [
            {
                "device_id": "SCS-R1",
                "lab_code": "LAB-1",
                "branch": "CSE",
                "section": "A",
                "category": "game",
                "risk_score": 85,
                "status": "open",
                "created_at": now - timedelta(hours=4),
            },
            {
                "device_id": "SCS-R1",
                "lab_code": "LAB-1",
                "branch": "CSE",
                "section": "A",
                "category": "game",
                "risk_score": 75,
                "status": "resolved",
                "created_at": now - timedelta(days=2),
            },
            {
                "device_id": "SCS-R2",
                "lab_code": "LAB-2",
                "branch": "IT",
                "section": "B",
                "category": "social",
                "risk_score": 40,
                "status": "false_positive",
                "created_at": now - timedelta(days=12),
            },
        ]
    )

    admin = {"role": "super_admin", "email": "admin@college.edu"}

    daily = generate_report_data(report_type="daily", user=admin, db=db_or_skip)
    assert daily["summary"]["total_incidents"] == 1
    assert daily["summary"]["resolved_incidents"] == 0
    assert daily["summary"]["unresolved_incidents"] == 1

    weekly = generate_report_data(report_type="weekly", user=admin, db=db_or_skip)
    assert weekly["summary"]["total_incidents"] == 2
    assert weekly["summary"]["resolved_incidents"] == 1
    assert weekly["summary"]["unresolved_incidents"] == 1

    monthly = generate_report_data(report_type="monthly", user=admin, db=db_or_skip)
    assert monthly["summary"]["total_incidents"] == 3
    assert monthly["summary"]["resolved_incidents"] == 2

    cat_rep = generate_report_data(report_type="category_analysis", user=admin, db=db_or_skip)
    assert cat_rep["rows"][0][0] == "game"
    assert cat_rep["rows"][0][1] == 2

    lab_rep = generate_report_data(report_type="lab_risk", user=admin, db=db_or_skip)
    assert lab_rep["rows"][0][0] == "LAB-1"
    assert lab_rep["rows"][0][1] == 2
    assert lab_rep["rows"][0][3] == 2  # high_risk >= 70

    rep_inc = generate_report_data(report_type="repeated_incidents", user=admin, db=db_or_skip)
    assert len(rep_inc["rows"]) == 1
    assert rep_inc["rows"][0][0] == "SCS-R1"
    assert rep_inc["rows"][0][2] == 2


def test_attach_ai_report_summary_provider_success_fallback_and_pdf(db_or_skip):
    now = datetime.now(timezone.utc)
    db_or_skip["incidents"].insert_one(
        {
            "device_id": "SCS-R9",
            "lab_code": "LAB-3",
            "category": "proxy_vpn",
            "risk_score": 88,
            "status": "open",
            "created_at": now - timedelta(hours=1),
        }
    )
    admin = {"role": "college_admin", "email": "admin@college.edu"}
    report = generate_report_data(report_type="weekly", user=admin, db=db_or_skip)

    gem = GeminiProvider(
        api_key="AIza_dummy",
        client_factory=lambda *a, **kw: SimpleNamespace(
            models=SimpleNamespace(
                generate_content=lambda **kw: SimpleNamespace(
                    text="Weekly summary: 1 unresolved proxy_vpn incident recorded in LAB-3."
                )
            )
        ),
    )
    orch = AIOrchestrator(primary_llm="gemini", gemini_provider=gem, enabled_providers={"groq": False})

    enriched = attach_ai_report_summary(report, orchestrator=orch, llm_provider="gemini")
    assert enriched["ai"]["provider"] == "gemini"
    assert enriched["ai"]["status"] == "generated"
    assert enriched["ai"]["generated_at"] == enriched["generated_at"]
    assert "LAB-3" in enriched["ai"]["summary"]

    pdf_bytes = build_report_pdf(enriched)
    assert pdf_bytes.startswith(b"%PDF")

    # Provider failure / disabled -> local deterministic fallback
    orch.set_provider_enabled("gemini", False)
    fallback_rep = attach_ai_report_summary(
        generate_report_data(report_type="weekly", user=admin, db=db_or_skip),
        orchestrator=orch,
    )
    assert fallback_rep["ai"]["provider"] == "local_summary"
    assert fallback_rep["ai"]["status"] == "fallback"
    assert "1 incident(s) recorded" in fallback_rep["ai"]["summary"]
