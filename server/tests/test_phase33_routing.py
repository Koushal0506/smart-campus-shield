"""Tests for Phase 33: Multi-AI task routing, admin configuration, availability, and fallback."""

from datetime import datetime, timezone
from types import SimpleNamespace

from app.ai.gemini_provider import GeminiProvider
from app.ai.groq_provider import GroqProvider
from app.ai.orchestrator import AIOrchestrator, TASK_ROUTING_PLAN


def test_local_tasks_never_call_external_llms():
    external_calls = []

    def fail_if_called(*args, **kwargs):
        external_calls.append((args, kwargs))
        raise AssertionError("External LLM must never be called for local tasks")

    gem = GeminiProvider(api_key="AIza_dummy", client_factory=fail_if_called)
    groq = GroqProvider(api_key="gsk_dummy", post_fn=fail_if_called)
    orch = AIOrchestrator(
        primary_llm="gemini",
        fallback_llm="groq",
        gemini_provider=gem,
        groq_provider=groq,
    )

    c = orch.dispatch(
        "classify_activity",
        {"app_name": "chrome.exe", "window_title": "Poki", "domain": "poki.com"},
        use_cache=False,
    )
    a = orch.dispatch(
        "detect_anomaly",
        {"samples": [{"timestamp": datetime.now(timezone.utc), "app_name": "code.exe", "domain": None}]},
    )
    r = orch.dispatch("risk_analysis", {"category": "game", "accumulated_seconds": 30})
    o = orch.dispatch("ocr_postprocess", {"entries": [{"confidence_level": "High"}]})
    d = orch.dispatch(
        "immediate_security_decision",
        {"rule_matched": True, "risk_score": 75, "ml_confidence": 0.9},
    )

    assert external_calls == []
    assert c["generated_by"] == "local_ml"
    assert a["generated_by"] == "isolation_forest"
    assert r["generated_by"] == "risk_engine"
    assert o["generated_by"] == "ocr_matcher"
    assert d["generated_by"] == "local_rules_and_ml"
    assert d["create_incident"] is True
    assert TASK_ROUTING_PLAN["immediate_security_decision"] == "local_rules_and_ml"


def test_primary_failure_falls_back_to_secondary_then_local_and_records_provider():
    def failing_gemini_factory(*args, **kwargs):
        raise TimeoutError("Gemini unreachable")

    def ok_groq_post(url, *, json, headers, timeout):
        return SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: {"choices": [{"message": {"content": "Groq fallback explanation for lab admin."}}]},
        )

    gem = GeminiProvider(api_key="AIza_dummy", client_factory=failing_gemini_factory)
    groq = GroqProvider(api_key="gsk_dummy", post_fn=ok_groq_post)
    orch = AIOrchestrator(
        primary_llm="gemini",
        fallback_llm="groq",
        gemini_provider=gem,
        groq_provider=groq,
    )

    exp = orch.dispatch(
        "explain_incident",
        {
            "category": "game",
            "app_name": "chrome.exe",
            "window_title": "Poki",
            "domain": "poki.com",
            "risk_score": 82,
            "base_explanation": "Local rule explanation.",
        },
        use_cache=False,
    )
    assert exp["ok"] is True
    assert exp["provider"] == "groq"
    assert exp["generated_by"] == "groq"
    assert "Groq fallback" in exp["explanation"]

    # Now disable Groq too -> safe local fallback
    orch.set_provider_enabled("groq", False)
    exp_local = orch.dispatch(
        "explain_incident",
        {
            "category": "game",
            "app_name": "chrome.exe",
            "window_title": "Poki",
            "domain": "poki.com",
            "risk_score": 82,
            "base_explanation": "Local rule explanation.",
        },
        use_cache=False,
    )
    assert exp_local["provider"] == "local_fallback"
    assert exp_local["generated_by"] == "local_fallback"
    assert exp_local["explanation"] == "Local rule explanation."

    stats = orch.get_routing_stats()
    assert stats["last_provider_by_task"]["explain_incident"] == "local_fallback"
    assert stats["provider_usage_counts"]["groq"] == 1
    assert stats["provider_usage_counts"]["local_fallback"] == 1


def test_configure_llm_routing_and_provider_availability(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    order: list[str] = []

    def ok_gem_factory(*args, **kwargs):
        order.append("gemini")
        return SimpleNamespace(
            models=SimpleNamespace(
                generate_content=lambda **kw: SimpleNamespace(text="Gemini weekly security report summary.")
            )
        )

    def ok_groq_post(*args, **kwargs):
        order.append("groq")
        return SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: {"choices": [{"message": {"content": "Groq weekly security report summary."}}]},
        )

    gem = GeminiProvider(api_key="", client_factory=ok_gem_factory)
    groq = GroqProvider(api_key="gsk_dummy", post_fn=ok_groq_post)
    orch = AIOrchestrator(gemini_provider=gem, groq_provider=groq)

    avail = orch.get_provider_availability()
    assert avail["local_ml"]["available"] is True
    assert avail["gemini"]["configured"] is False
    assert avail["gemini"]["available"] is False
    assert avail["groq"]["configured"] is True
    assert avail["groq"]["available"] is True

    orch.configure_llm_routing(primary_llm="groq", fallback_llm="gemini")
    res = orch.dispatch(
        "summarize_report",
        {"title": "Weekly Lab Report", "summary": {"row_count": 3, "total_incidents": 5}},
        use_cache=False,
    )
    assert res["provider"] == "groq"
    assert order == ["groq"]

    orch.set_provider_enabled("groq", False)
    avail_after = orch.get_provider_availability()
    assert avail_after["groq"]["available"] is False
