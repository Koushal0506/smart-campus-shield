"""Independent offline tests for Phase 32: Groq AI provider, rate limits, and orchestrator routing."""

from types import SimpleNamespace
import requests

from app.ai.gemini_provider import GeminiProvider
from app.ai.groq_provider import DEFAULT_GROQ_MODEL, GroqProvider
from app.ai.llm_explainer import explain_incident_optional
from app.ai.orchestrator import AIOrchestrator


def _mock_response(status_code=200, json_data=None, headers=None):
    return SimpleNamespace(
        status_code=status_code,
        headers=headers or {},
        json=lambda: json_data if json_data is not None else {},
    )


def test_groq_provider_config_rate_limit_timeout_and_validation(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    unconfigured = GroqProvider()
    assert unconfigured.is_configured() is False
    assert unconfigured.model == DEFAULT_GROQ_MODEL
    assert unconfigured.generate_text("hello") is None

    # 429 rate limit handling
    rate_limited = GroqProvider(
        api_key="gsk_test_dummy_key",
        post_fn=lambda *a, **kw: _mock_response(429, headers={"Retry-After": "30"}),
    )
    assert rate_limited.is_configured() is True
    assert rate_limited.generate_text("hello") is None

    # 500 server error handling
    server_err = GroqProvider(
        api_key="gsk_test_dummy_key",
        post_fn=lambda *a, **kw: _mock_response(500),
    )
    assert server_err.generate_text("hello") is None

    # Timeout handling
    def raise_timeout(*a, **kw):
        raise requests.Timeout("timed out")

    timed_out = GroqProvider(api_key="gsk_test_dummy_key", post_fn=raise_timeout)
    assert timed_out.generate_text("hello") is None

    # Invalid / leaked-key response rejection
    leaked = GroqProvider(
        api_key="gsk_test_dummy_key",
        post_fn=lambda *a, **kw: _mock_response(
            200, {"choices": [{"message": {"content": "Secret gsk_12345678901234567890123456"}}]}
        ),
    )
    assert leaked.generate_text("hello") is None


def test_groq_provider_interface_methods_and_sanitization():
    captured_payloads: list[dict] = []

    def ok_post(url, *, json, headers, timeout):
        captured_payloads.append(json)
        return _mock_response(
            200,
            {"choices": [{"message": {"content": "Groq concise security summary for lab administrator."}}]},
        )

    groq = GroqProvider(api_key="gsk_test_dummy_key", post_fn=ok_post)
    assert groq.explain_incident(
        {
            "category": "game",
            "app_name": "chrome.exe",
            "domain": "poki.com",
            "window_title": "Play student@college.edu https://poki.com?token=secret",
            "risk_score": 82,
            "username": "alice",
        }
    )
    assert groq.summarize_security_report(
        {"title": "Weekly Lab Report", "summary": {"row_count": 4, "total_incidents": 6}}
    )
    assert groq.summarize_activity_patterns(
        {"patterns": [{"category": "game", "domain": "poki.com", "count": 5}]}
    )
    assert groq.recommend_admin_actions({"category": "proxy_vpn", "risk_score": 88})
    assert groq.answer_admin_question({"question": "How many active incidents?", "stats": {"active_incidents": 2}})
    assert len(captured_payloads) == 5
    # Verify PII/query string was stripped before prompt construction
    first_prompt = captured_payloads[0]["messages"][0]["content"]
    assert "alice" not in first_prompt
    assert "token=secret" not in first_prompt
    assert "student@college.edu" not in first_prompt


def test_orchestrator_routes_to_groq_and_falls_back_from_gemini_to_groq_to_local():
    def ok_post(url, *, json, headers, timeout):
        return _mock_response(
            200,
            {"choices": [{"message": {"content": "Groq response: fast administrative summary."}}]},
        )

    failing_gemini = GeminiProvider(
        api_key="AIza_dummy_key",
        client_factory=lambda *a, **kw: (_ for _ in ()).throw(TimeoutError("gemini down")),
    )
    working_groq = GroqProvider(api_key="gsk_test_dummy_key", post_fn=ok_post)

    orch = AIOrchestrator(
        primary_llm="gemini",
        fallback_llm="groq",
        gemini_provider=failing_gemini,
        groq_provider=working_groq,
    )

    rep = orch.dispatch(
        "summarize_report",
        {"title": "Daily Summary", "summary": {"row_count": 3, "total_incidents": 4}},
        use_cache=False,
    )
    assert rep["ok"] is True
    assert rep["provider"] == "groq"
    assert rep["fallback_used"] is False

    rec = orch.dispatch("admin_recommendations", {"category": "game", "risk_score": 75}, use_cache=False)
    assert rec["provider"] == "groq"

    qa = orch.dispatch(
        "admin_qa",
        {"question": "Any active alerts?", "stats": {"total_computers": 10, "online_computers": 9, "active_incidents": 1}},
        use_cache=False,
    )
    assert qa["provider"] == "groq"

    # Disable Groq too -> local deterministic fallback keeps working
    orch.set_provider_enabled("groq", False)
    local_rep = orch.dispatch(
        "summarize_report",
        {"title": "Daily Summary", "summary": {"row_count": 3, "total_incidents": 4}},
        use_cache=False,
    )
    assert local_rep["ok"] is True
    assert local_rep["provider"] == "local_summary"
    assert local_rep["fallback_used"] is True


def test_explain_incident_optional_uses_groq_provider(monkeypatch):
    fake_groq = GroqProvider(
        api_key="gsk_test_dummy_key",
        post_fn=lambda *a, **kw: _mock_response(
            200, {"choices": [{"message": {"content": "Groq alert: restricted gaming site accessed."}}]}
        ),
    )
    monkeypatch.setattr("app.ai.llm_explainer.get_groq_provider", lambda: fake_groq)
    out = explain_incident_optional(
        category="game",
        app_name="chrome.exe",
        window_title="Poki",
        domain="poki.com",
        risk_score=80,
        provider="groq",
    )
    assert out == "Groq alert: restricted gaming site accessed."
