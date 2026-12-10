"""Offline tests for Phase 31: Google Gemini AI integration, sanitization, validation, and fallback."""

from types import SimpleNamespace

from app.ai.gemini_provider import (
    DEFAULT_GEMINI_MODEL,
    GeminiProvider,
    sanitize_gemini_context,
    validate_gemini_response,
)
from app.ai.llm_explainer import explain_incident_optional
from app.ai.orchestrator import AIOrchestrator


def test_sanitize_gemini_context_strips_pii_and_raw_browser_content():
    raw = {
        "category": "game",
        "app_name": "chrome.exe",
        "domain": "poki.com",
        "window_title": "Contact student@college.edu on https://poki.com/play?token=secret#frag",
        "risk_score": 150,
        "username": "john.doe",
        "student": "John Doe",
        "email": "john@college.edu",
        "ip_address": "192.168.1.50",
        "raw_url": "https://poki.com/play?secret=123",
        "page_content": "private html body",
        "cookies": "session=abc",
        "passwords": "hunter2",
    }
    clean = sanitize_gemini_context(raw)
    assert clean["category"] == "game"
    assert clean["risk_score"] == 100
    assert "[redacted-email]" in clean["window_title"]
    assert "token=secret" not in clean["window_title"]
    assert "#frag" not in clean["window_title"]
    for forbidden in ("username", "student", "email", "ip_address", "raw_url", "page_content", "cookies", "passwords"):
        assert forbidden not in clean


def test_validate_gemini_response_rejects_unsafe_or_invalid_outputs():
    assert validate_gemini_response(None) is None
    assert validate_gemini_response("short") is None
    assert validate_gemini_response("x" * 2001) is None
    assert validate_gemini_response("<script>alert(1)</script> valid length") is None
    assert validate_gemini_response("javascript:alert(1) valid length") is None
    assert validate_gemini_response("Leaked key AIzaSyD12345678901234567890abcdef") is None
    assert validate_gemini_response("Bad\x00control char text") is None
    assert validate_gemini_response("  Valid concise security summary for lab admin.  ") == (
        "Valid concise security summary for lab admin."
    )


def test_gemini_provider_handles_missing_key_timeout_and_errors(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    unconfigured = GeminiProvider()
    assert unconfigured.is_configured() is False
    assert unconfigured.model == DEFAULT_GEMINI_MODEL
    assert unconfigured.generate_text("hello") is None

    def timeout_factory(api_key, timeout_s):
        raise TimeoutError("request timed out")

    timed_out = GeminiProvider(api_key="dummy-test-key", client_factory=timeout_factory)
    assert timed_out.is_configured() is True
    assert timed_out.generate_text("hello") is None

    def invalid_response_factory(api_key, timeout_s):
        return SimpleNamespace(
            models=SimpleNamespace(
                generate_content=lambda **kwargs: SimpleNamespace(text="<script>bad</script>"),
            )
        )

    invalid_resp = GeminiProvider(api_key="dummy-test-key", client_factory=invalid_response_factory)
    assert invalid_resp.generate_text("hello") is None


def test_orchestrator_routes_all_gemini_tasks_and_falls_back_cleanly(monkeypatch):
    seen_prompts: list[str] = []

    def ok_factory(api_key, timeout_s):
        def _gen(*, model, contents, config):
            seen_prompts.append(contents)
            return SimpleNamespace(text=f"Gemini response ({model}): concise administrative guidance.")

        return SimpleNamespace(models=SimpleNamespace(generate_content=_gen))

    gem = GeminiProvider(api_key="dummy-test-key", model="gemini-3.5-flash-lite", client_factory=ok_factory)
    orch = AIOrchestrator(
        primary_llm="gemini",
        gemini_provider=gem,
        enabled_providers={"groq": False},
    )

    rep = orch.dispatch(
        "summarize_report",
        {
            "title": "Weekly Lab Security Report",
            "report_type": "weekly",
            "summary": {"row_count": 5, "total_incidents": 9, "resolved_incidents": 7, "unresolved_incidents": 2},
        },
        use_cache=False,
    )
    assert rep["ok"] is True
    assert rep["provider"] == "gemini"
    assert rep["fallback_used"] is False

    pat = orch.dispatch(
        "pattern_summary",
        {"patterns": [{"category": "game", "domain": "poki.com", "count": 4}]},
        use_cache=False,
    )
    assert pat["ok"] is True
    assert pat["provider"] == "gemini"

    rec = orch.dispatch(
        "admin_recommendations",
        {"category": "proxy_vpn", "risk_score": 85, "summary": {"total_incidents": 3}},
        use_cache=False,
    )
    assert rec["ok"] is True
    assert rec["provider"] == "gemini"

    qa = orch.dispatch(
        "admin_qa",
        {"question": "Are any labs showing repeated gaming alerts?", "stats": {"total_computers": 20, "online_computers": 18, "active_incidents": 2}},
        use_cache=False,
    )
    assert qa["ok"] is True
    assert qa["provider"] == "gemini"
    assert len(seen_prompts) == 4

    # Disable Gemini and verify deterministic local fallback keeps working
    orch.set_provider_enabled("gemini", False)
    rep_fb = orch.dispatch(
        "summarize_report",
        {"title": "Weekly Lab Security Report", "summary": {"row_count": 5, "total_incidents": 9}},
        use_cache=False,
    )
    assert rep_fb["ok"] is True
    assert rep_fb["provider"] == "local_summary"
    assert rep_fb["fallback_used"] is True

    pat_fb = orch.dispatch(
        "pattern_summary",
        {"patterns": [{"category": "game", "domain": "poki.com", "count": 4}]},
        use_cache=False,
    )
    assert pat_fb["provider"] == "local_summary"
    assert pat_fb["fallback_used"] is True

    rec_fb = orch.dispatch("admin_recommendations", {"category": "game"}, use_cache=False)
    assert rec_fb["provider"] == "local_recommendations"
    assert rec_fb["fallback_used"] is True

    qa_fb = orch.dispatch(
        "admin_qa",
        {"question": "Status?", "stats": {"total_computers": 20, "online_computers": 18, "active_incidents": 2}},
        use_cache=False,
    )
    assert qa_fb["provider"] == "local_qa"
    assert qa_fb["fallback_used"] is True


def test_explain_incident_optional_uses_gemini_provider(monkeypatch):
    fake = GeminiProvider(
        api_key="dummy-test-key",
        client_factory=lambda k, t: SimpleNamespace(
            models=SimpleNamespace(
                generate_content=lambda **kwargs: SimpleNamespace(
                    text="Gaming domain poki.com was accessed during a monitored lab session."
                )
            )
        ),
    )
    monkeypatch.setattr("app.ai.llm_explainer.get_gemini_provider", lambda: fake)
    out = explain_incident_optional(
        category="game",
        app_name="chrome.exe",
        window_title="Poki",
        domain="poki.com",
        risk_score=78,
        provider="gemini",
    )
    assert out == "Gaming domain poki.com was accessed during a monitored lab session."
