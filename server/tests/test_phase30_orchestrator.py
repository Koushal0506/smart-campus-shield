"""Tests for Phase 30: Centralized AI Orchestrator routing, toggles, fallbacks, and caching."""

from datetime import datetime, timezone
import pytest

from app.ai.orchestrator import (
    AIOrchestrator,
    SUPPORTED_AI_TASKS,
    generate_significant_incident_explanation,
    get_ai_orchestrator,
    orchestrate_ai_classification,
)


def test_supported_ai_tasks_present():
    assert SUPPORTED_AI_TASKS == {
        "classify_activity",
        "detect_anomaly",
        "risk_analysis",
        "explain_incident",
        "summarize_report",
        "pattern_summary",
        "admin_recommendations",
        "admin_qa",
        "ocr_postprocess",
        "immediate_security_decision",
    }


def test_unsupported_task_raises_value_error():
    orch = AIOrchestrator()
    with pytest.raises(ValueError, match="Unsupported AI task"):
        orch.dispatch("unknown_task", {})


def test_classify_activity_routing_and_toggle():
    orch = AIOrchestrator()
    res = orch.dispatch(
        "classify_activity",
        {
            "app_name": "chrome.exe",
            "window_title": "Play Free Online Games - Poki",
            "domain": "poki.com",
        },
        use_cache=False,
    )
    assert res["ok"] is True
    assert res["provider"] == "local_ml"
    assert res["cached"] is False

    orch.set_provider_enabled("local_ml", False)
    disabled_res = orch.dispatch(
        "classify_activity",
        {"app_name": "chrome.exe", "window_title": "Poki", "domain": "poki.com"},
        use_cache=False,
    )
    assert disabled_res["ok"] is True
    assert disabled_res["provider"] == "disabled"
    assert disabled_res["needs_review"] is True


def test_detect_anomaly_routing_and_toggle():
    orch = AIOrchestrator()
    samples = [
        {"timestamp": datetime(2026, 12, 10, 10, 0, i, tzinfo=timezone.utc), "app_name": "code.exe", "domain": None}
        for i in range(5)
    ]
    res = orch.dispatch("detect_anomaly", {"samples": samples})
    assert res["ok"] is True
    assert res["provider"] == "isolation_forest"
    assert res["anomaly"] is False

    orch.set_provider_enabled("isolation_forest", False)
    disabled_res = orch.dispatch("detect_anomaly", {"samples": samples})
    assert disabled_res["ok"] is True
    assert disabled_res["provider"] == "disabled"
    assert disabled_res["reason"] == "provider_disabled"


def test_risk_analysis_routing_and_toggle():
    orch = AIOrchestrator()
    res = orch.dispatch(
        "risk_analysis",
        {
            "category": "game",
            "accumulated_seconds": 60,
            "prior_incidents_24h": 1,
            "off_hours": True,
            "practical_session": True,
            "anomaly_flagged": True,
        },
    )
    assert res["ok"] is True
    assert res["provider"] == "risk_engine"
    assert 0 <= res["risk_score"] <= 100
    assert isinstance(res["risk_factors"], list)

    orch.set_provider_enabled("risk_engine", False)
    disabled_res = orch.dispatch("risk_analysis", {"category": "game"})
    assert disabled_res["provider"] == "disabled"
    assert disabled_res["risk_score"] == 0


def test_explain_incident_primary_fallback_and_local_fallback():
    calls: list[str] = []

    def fake_llm(*, category, app_name, window_title, domain, risk_score, provider):
        calls.append(provider)
        if provider == "gemini":
            raise RuntimeError("gemini quota exceeded")
        if provider == "groq":
            return f"[{provider}] Restricted {category} activity detected."
        return None

    orch = AIOrchestrator(primary_llm="gemini", fallback_llm="groq", llm_fn=fake_llm)
    res = orch.dispatch(
        "explain_incident",
        {
            "category": "game",
            "app_name": "chrome.exe",
            "window_title": "Poki Games",
            "domain": "poki.com",
            "risk_score": 80,
            "base_explanation": "Base rule match.",
        },
        use_cache=False,
    )
    assert res["ok"] is True
    assert res["provider"] == "groq"
    assert res["fallback_used"] is False
    assert "[groq]" in res["explanation"]
    assert calls == ["gemini", "groq"]

    # When both primary and fallback are disabled, local_fallback is used.
    orch.set_provider_enabled("gemini", False)
    orch.set_provider_enabled("groq", False)
    local_res = orch.dispatch(
        "explain_incident",
        {
            "category": "game",
            "app_name": "chrome.exe",
            "window_title": "Poki Games",
            "domain": "poki.com",
            "risk_score": 80,
            "base_explanation": "Base rule match.",
        },
        use_cache=False,
    )
    assert local_res["ok"] is True
    assert local_res["provider"] == "local_fallback"
    assert local_res["fallback_used"] is True
    assert local_res["explanation"] == "Base rule match."


def test_summarize_report_admin_qa_and_ocr_postprocess_routes():
    orch = AIOrchestrator(enabled_providers={"gemini": False, "groq": False})

    rep = orch.dispatch(
        "summarize_report",
        {
            "title": "Daily Lab Report",
            "summary": {"row_count": 4, "total_incidents": 7, "window_start": "2026-12-10", "window_end": "2026-12-11"},
        },
    )
    assert rep["ok"] is True
    assert rep["provider"] == "local_summary"
    assert "7 incident(s) across 4 row(s)" in rep["summary_text"]

    qa = orch.dispatch(
        "admin_qa",
        {"question": "How many computers are online?", "stats": {"total_computers": 30, "online_computers": 24, "active_incidents": 2}},
    )
    assert qa["ok"] is True
    assert qa["provider"] == "local_qa"
    assert "30 computers (24 online), 2 active incidents" in qa["answer"]

    ocr = orch.dispatch(
        "ocr_postprocess",
        {"entries": [{"confidence_level": "High"}, {"confidence_level": "Low"}, {"confidence_level": "Low"}]},
    )
    assert ocr["ok"] is True
    assert ocr["provider"] == "ocr_matcher"
    assert ocr["entry_count"] == 3
    assert ocr["low_confidence_count"] == 2
    assert ocr["requires_human_approval"] is True


def test_deduplication_cache_returns_cached_on_repeat():
    orch = AIOrchestrator(cache_max_size=16, enabled_providers={"gemini": False, "groq": False})
    payload = {
        "title": "Weekly Report",
        "summary": {"row_count": 2, "total_incidents": 3, "window_start": "2026-12-01", "window_end": "2026-12-07"},
    }
    first = orch.dispatch("summarize_report", payload)
    second = orch.dispatch("summarize_report", payload)
    assert first["cached"] is False
    assert second["cached"] is True
    assert second["summary_text"] == first["summary_text"]


def test_backward_compatible_helpers_and_singleton():
    assert get_ai_orchestrator() is get_ai_orchestrator()
    cls_res = orchestrate_ai_classification(
        app_name="chrome.exe",
        window_title="Online Games - Poki",
        domain="poki.com",
    )
    assert "label" in cls_res
    assert "confidence" in cls_res

    exp = generate_significant_incident_explanation(
        category="game",
        app_name="chrome.exe",
        window_title="Poki",
        domain="poki.com",
        risk_score=75,
        base_explanation="Restricted gaming domain detected.",
        llm_provider="none",
    )
    assert exp == "Restricted gaming domain detected."
