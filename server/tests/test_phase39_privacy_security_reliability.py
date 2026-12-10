"""Tests for Phase 39: Privacy filtering, security controls, configurable retries, and reliability."""

from types import SimpleNamespace
import requests

from app.ai.gemini_provider import GeminiProvider, sanitize_gemini_context
from app.ai.groq_provider import GroqProvider


def test_privacy_filtering_strips_device_ids_and_all_sensitive_fields():
    raw = {
        "category": "game",
        "app_name": "chrome.exe",
        "domain": "poki.com",
        "window_title": "Device SCS-70ECFA95 user alice@college.edu https://poki.com/play?auth=xyz#top",
        "question": "Check SCS-70ECFA95 and bob@college.edu",
        "device_id": "SCS-70ECFA95",
        "hostname": "LAB1-PC05",
        "mac_address": "AA:BB:CC:DD:EE:FF",
        "username": "alice",
        "student_name": "Alice",
        "email": "alice@college.edu",
        "ip_address": "10.0.0.5",
        "api_key": "secret-key",
        "token": "secret-token",
        "private_messages": "hello",
        "clipboard": "copied secret",
        "passwords": "pw123",
        "page_content": "<html>secret</html>",
    }
    clean = sanitize_gemini_context(raw)
    for forbidden in (
        "device_id",
        "hostname",
        "mac_address",
        "username",
        "student_name",
        "email",
        "ip_address",
        "api_key",
        "token",
        "private_messages",
        "clipboard",
        "passwords",
        "page_content",
    ):
        assert forbidden not in clean

    assert "SCS-70ECFA95" not in clean["window_title"]
    assert "alice@college.edu" not in clean["window_title"]
    assert "auth=xyz" not in clean["window_title"]
    assert "SCS-70ECFA95" not in clean["question"]
    assert "bob@college.edu" not in clean["question"]


def test_configurable_retries_for_gemini_and_groq():
    gem_calls = {"n": 0}

    def flaky_gem(api_key, timeout_s):
        gem_calls["n"] += 1
        if gem_calls["n"] == 1:
            raise TimeoutError("transient timeout")
        return SimpleNamespace(
            models=SimpleNamespace(
                generate_content=lambda **kw: SimpleNamespace(text="Gemini succeeded on retry.")
            )
        )

    gem = GeminiProvider(api_key="AIza_dummy", max_retries=1, client_factory=flaky_gem)
    assert gem.generate_text("test prompt") == "Gemini succeeded on retry."
    assert gem_calls["n"] == 2

    groq_calls = {"n": 0}

    def flaky_groq(*args, **kwargs):
        groq_calls["n"] += 1
        if groq_calls["n"] == 1:
            return SimpleNamespace(status_code=503, headers={}, json=lambda: {})
        return SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: {"choices": [{"message": {"content": "Groq succeeded on retry."}}]},
        )

    groq = GroqProvider(api_key="gsk_dummy", max_retries=1, post_fn=flaky_groq)
    assert groq.generate_text("test prompt") == "Groq succeeded on retry."
    assert groq_calls["n"] == 2

    # 401/429 must NOT blindly retry
    auth_calls = {"n": 0}

    def unauth_groq(*args, **kwargs):
        auth_calls["n"] += 1
        return SimpleNamespace(status_code=401, headers={}, json=lambda: {})

    groq_unauth = GroqProvider(api_key="gsk_dummy", max_retries=2, post_fn=unauth_groq)
    assert groq_unauth.generate_text("test prompt") is None
    assert auth_calls["n"] == 1
