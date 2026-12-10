"""Optional Groq AI provider using Groq's OpenAI-compatible Chat Completions API.

Follows the exact same interface as GeminiProvider, reuses the shared PII/URL
sanitizer and response validator, and falls back gracefully on rate limits,
timeouts, or API failures without ever exposing API credentials.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Callable

import requests

from app.ai.gemini_provider import sanitize_gemini_context, validate_gemini_response

_LOGGER = logging.getLogger("scs.ai.groq")

DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_GROQ_TIMEOUT_SECONDS = 10.0
GROQ_CHAT_COMPLETIONS_URL = "https://api.groq.com/openai/v1/chat/completions"


class GroqProvider:
    """Encapsulates Groq API calls with timeout, rate-limit handling, and validation."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
        post_fn: Callable[..., Any] | None = None,
    ) -> None:
        self._explicit_api_key = api_key
        self._explicit_model = model
        self._explicit_timeout = timeout_seconds
        self._explicit_retries = max_retries
        self._post_fn = post_fn or requests.post

    @property
    def api_key(self) -> str:
        if self._explicit_api_key is not None:
            return self._explicit_api_key.strip()
        return os.environ.get("GROQ_API_KEY", "").strip()

    @property
    def model(self) -> str:
        if self._explicit_model is not None:
            return self._explicit_model.strip() or DEFAULT_GROQ_MODEL
        return os.environ.get("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL

    @property
    def timeout_seconds(self) -> float:
        if self._explicit_timeout is not None:
            return max(1.0, float(self._explicit_timeout))
        raw = os.environ.get("GROQ_TIMEOUT_SECONDS", "").strip()
        if not raw:
            return DEFAULT_GROQ_TIMEOUT_SECONDS
        try:
            return max(1.0, float(raw))
        except ValueError:
            return DEFAULT_GROQ_TIMEOUT_SECONDS

    @property
    def max_retries(self) -> int:
        if self._explicit_retries is not None:
            return max(0, min(2, int(self._explicit_retries)))
        raw = os.environ.get("GROQ_MAX_RETRIES", "1").strip()
        try:
            return max(0, min(2, int(raw or "1")))
        except ValueError:
            return 1

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def generate_text(
        self,
        prompt: str,
        *,
        max_output_tokens: int = 300,
        temperature: float = 0.2,
    ) -> str | None:
        """Call Groq Chat Completions safely with timeout, retries on transient errors, and validation."""
        key = self.api_key
        if not key:
            return None
        attempts = 1 + self.max_retries
        for attempt in range(attempts):
            try:
                resp = self._post_fn(
                    GROQ_CHAT_COMPLETIONS_URL,
                    json={
                        "model": self.model,
                        "messages": [{"role": "user", "content": prompt}],
                        "max_tokens": int(max_output_tokens),
                        "temperature": float(temperature),
                    },
                    headers={
                        "Authorization": f"Bearer {key}",
                        "Content-Type": "application/json",
                    },
                    timeout=self.timeout_seconds,
                )
                status = int(getattr(resp, "status_code", 0) or 0)
                if status == 429:
                    retry_after = getattr(resp, "headers", {}).get("Retry-After", "unknown")
                    _LOGGER.warning("Groq rate limit hit (429, Retry-After=%s); falling back.", retry_after)
                    return None
                if 400 <= status < 500:
                    _LOGGER.warning("Groq API returned HTTP %s; falling back.", status)
                    return None
                if status >= 500:
                    _LOGGER.warning("Groq API returned HTTP %s (attempt %d/%d).", status, attempt + 1, attempts)
                    continue

                data = resp.json()
                raw_text = data["choices"][0]["message"]["content"]
                validated = validate_gemini_response(raw_text)
                if validated is None:
                    _LOGGER.warning("Groq response failed validation; falling back.")
                return validated
            except (requests.Timeout, TimeoutError):
                _LOGGER.warning("Groq request timed out after %.1fs (attempt %d/%d).", self.timeout_seconds, attempt + 1, attempts)
            except (requests.RequestException, KeyError, IndexError, TypeError, ValueError) as exc:
                _LOGGER.warning("Groq request failed safely (%s, attempt %d/%d).", exc.__class__.__name__, attempt + 1, attempts)
        return None

    def explain_incident(self, payload: dict[str, Any]) -> str | None:
        ctx = sanitize_gemini_context(payload)
        prompt = (
            "In 2 concise sentences for a college lab administrator (no student PII, no markdown), "
            f"explain this security alert: category={ctx.get('category', 'policy')}, "
            f"app={ctx.get('app_name', 'unknown')}, domain={ctx.get('domain', 'none')}, "
            f"title={ctx.get('window_title', '')}, risk_score={ctx.get('risk_score', 0)}/100."
        )
        return self.generate_text(prompt, max_output_tokens=450)

    def summarize_security_report(self, payload: dict[str, Any]) -> str | None:
        ctx = sanitize_gemini_context(payload)
        s = ctx.get("summary") or {}
        report_type = ctx.get("report_type") or "security"
        prompt = (
            f"Write a concise 3-sentence {report_type} lab security summary for a college administrator "
            f"(no student PII). Title: {ctx.get('title', 'Lab Security Report')}. "
            f"Window: {s.get('window_start', 'N/A')} to {s.get('window_end', 'N/A')}. "
            f"Total incidents: {s.get('total_incidents', 0)}, rows: {s.get('row_count', 0)}, "
            f"resolved: {s.get('resolved_incidents', 0)}, unresolved: {s.get('unresolved_incidents', 0)}."
        )
        return self.generate_text(prompt, max_output_tokens=240)

    def summarize_activity_patterns(self, payload: dict[str, Any]) -> str | None:
        ctx = sanitize_gemini_context(payload)
        patterns = ctx.get("patterns") or []
        prompt = (
            "In 2-3 concise sentences for a college lab administrator (no PII), summarize these "
            f"observed suspicious activity patterns: {patterns}."
        )
        return self.generate_text(prompt, max_output_tokens=220)

    def recommend_admin_actions(self, payload: dict[str, Any]) -> str | None:
        ctx = sanitize_gemini_context(payload)
        prompt = (
            "Provide 2-3 practical, non-destructive administrative recommendations for a college computer lab "
            f"based on this sanitized context (no PII): category={ctx.get('category', 'general')}, "
            f"risk_score={ctx.get('risk_score', 0)}/100, summary={ctx.get('summary', {})}."
        )
        return self.generate_text(prompt, max_output_tokens=240)

    def answer_admin_question(self, payload: dict[str, Any]) -> str | None:
        ctx = sanitize_gemini_context(payload)
        question = ctx.get("question", "")
        if not question:
            return None
        prompt = (
            "Answer this college lab administrator question concisely using only the provided "
            f"sanitized system snapshot (do not invent numbers): snapshot={ctx.get('stats', {})}. "
            f"Question: {question}"
        )
        return self.generate_text(prompt, max_output_tokens=240)


_DEFAULT_GROQ_PROVIDER = GroqProvider()


def get_groq_provider() -> GroqProvider:
    return _DEFAULT_GROQ_PROVIDER
