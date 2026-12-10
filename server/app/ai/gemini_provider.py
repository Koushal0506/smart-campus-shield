"""Optional Google Gemini AI provider using the official google-genai SDK.

Strictly optional: if GEMINI_API_KEY is unset, invalid, timed out, or errors,
all callers fall back gracefully to local deterministic outputs. Never sends
raw browser content, URLs with query strings, or student PII.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any, Callable

_LOGGER = logging.getLogger("scs.ai.gemini")

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GEMINI_TIMEOUT_SECONDS = 10.0

_FORBIDDEN_INPUT_KEYS = frozenset(
    {
        "username",
        "student",
        "student_name",
        "student_id",
        "email",
        "ip",
        "ip_address",
        "device_id",
        "hostname",
        "mac_address",
        "api_key",
        "token",
        "tokens",
        "private_message",
        "private_messages",
        "url",
        "raw_url",
        "page_content",
        "html",
        "cookies",
        "password",
        "passwords",
        "clipboard",
        "keystrokes",
        "headers",
    }
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_DEVICE_ID_RE = re.compile(r"\bSCS-[A-Za-z0-9\-_]+\b")
_URL_QUERY_RE = re.compile(r"(https?://[^\s?#]+)[?#]\S*")
_API_KEY_LEAK_RE = re.compile(r"(?:AIza[0-9A-Za-z\-_]{20,}|gsk_[0-9A-Za-z]{20,})")


def _sanitize_text(value: Any, *, max_len: int = 160) -> str:
    """Strip PII-like patterns, device IDs, URL query strings, and control chars from text."""
    text = str(value or "").strip()
    if not text:
        return ""
    text = _URL_QUERY_RE.sub(r"\1", text)
    text = _EMAIL_RE.sub("[redacted-email]", text)
    text = _DEVICE_ID_RE.sub("[device]", text)
    text = "".join(ch for ch in text if ch >= " " or ch in "\t")
    return text[:max_len]


def sanitize_gemini_context(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a strictly whitelisted, PII-free copy of context for Gemini prompts."""
    clean: dict[str, Any] = {}
    allowed_scalar_keys = (
        "category",
        "app_name",
        "domain",
        "window_title",
        "risk_score",
        "lab",
        "branch",
        "section",
        "title",
        "report_type",
        "question",
    )
    for key in allowed_scalar_keys:
        if key in payload and key not in _FORBIDDEN_INPUT_KEYS and payload[key] is not None:
            if key == "risk_score":
                try:
                    clean[key] = max(0, min(100, int(payload[key])))
                except (TypeError, ValueError):
                    clean[key] = 0
            elif key == "question":
                clean[key] = _sanitize_text(payload[key], max_len=300)
            elif key == "window_title":
                clean[key] = _sanitize_text(payload[key], max_len=120)
            else:
                clean[key] = _sanitize_text(payload[key], max_len=120)

    if isinstance(payload.get("summary"), dict):
        s = payload["summary"]
        clean["summary"] = {
            "row_count": int(s.get("row_count", 0) or 0),
            "total_incidents": int(s.get("total_incidents", s.get("row_count", 0)) or 0),
            "resolved_incidents": int(s.get("resolved_incidents", 0) or 0),
            "unresolved_incidents": int(s.get("unresolved_incidents", 0) or 0),
            "window_start": _sanitize_text(s.get("window_start", "N/A"), max_len=40),
            "window_end": _sanitize_text(s.get("window_end", "N/A"), max_len=40),
        }

    if isinstance(payload.get("stats"), dict):
        st = payload["stats"]
        clean["stats"] = {
            "total_computers": int(st.get("total_computers", 0) or 0),
            "online_computers": int(st.get("online_computers", 0) or 0),
            "active_incidents": int(st.get("active_incidents", 0) or 0),
        }

    if isinstance(payload.get("patterns"), list):
        clean_patterns = []
        for item in payload["patterns"][:10]:
            if isinstance(item, dict):
                clean_patterns.append(
                    {
                        "category": _sanitize_text(item.get("category"), max_len=40),
                        "domain": _sanitize_text(item.get("domain"), max_len=80),
                        "count": int(item.get("count", 0) or 0),
                    }
                )
        clean["patterns"] = clean_patterns

    return clean


def validate_gemini_response(text: Any, *, min_len: int = 8, max_len: int = 2000) -> str | None:
    """Validate generated Gemini text before returning or persisting it."""
    if not isinstance(text, str):
        return None
    cleaned = text.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        return None
    lowered = cleaned.lower()
    if "<script" in lowered or "javascript:" in lowered:
        return None
    if _API_KEY_LEAK_RE.search(cleaned):
        return None
    if any(ord(ch) < 32 and ch not in ("\n", "\r", "\t") for ch in cleaned):
        return None
    return cleaned


def _default_client_factory(api_key: str, timeout_seconds: float) -> Any:
    """Build a google.genai.Client with an explicit HTTP timeout."""
    from google import genai
    from google.genai import types

    timeout_ms = max(1000, int(float(timeout_seconds) * 1000))
    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(timeout=timeout_ms),
    )


class GeminiProvider:
    """Encapsulates Google Gemini API calls with timeout, sanitization, and validation."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
        client_factory: Callable[[str, float], Any] | None = None,
    ) -> None:
        self._explicit_api_key = api_key
        self._explicit_model = model
        self._explicit_timeout = timeout_seconds
        self._explicit_retries = max_retries
        self._client_factory = client_factory or _default_client_factory

    @property
    def api_key(self) -> str:
        if self._explicit_api_key is not None:
            return self._explicit_api_key.strip()
        return os.environ.get("GEMINI_API_KEY", "").strip()

    @property
    def model(self) -> str:
        if self._explicit_model is not None:
            return self._explicit_model.strip() or DEFAULT_GEMINI_MODEL
        return os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL

    @property
    def timeout_seconds(self) -> float:
        if self._explicit_timeout is not None:
            return max(1.0, float(self._explicit_timeout))
        raw = os.environ.get("GEMINI_TIMEOUT_SECONDS", "").strip()
        if not raw:
            return DEFAULT_GEMINI_TIMEOUT_SECONDS
        try:
            return max(1.0, float(raw))
        except ValueError:
            return DEFAULT_GEMINI_TIMEOUT_SECONDS

    @property
    def max_retries(self) -> int:
        if self._explicit_retries is not None:
            return max(0, min(2, int(self._explicit_retries)))
        raw = os.environ.get("GEMINI_MAX_RETRIES", "1").strip()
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
        """Call Gemini safely with timeout, configurable retries, and response validation."""
        key = self.api_key
        if not key:
            return None
        from google.genai import types

        attempts = 1 + self.max_retries
        for attempt in range(attempts):
            try:
                client = self._client_factory(key, self.timeout_seconds)
                response = client.models.generate_content(
                    model=self.model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        max_output_tokens=max_output_tokens,
                        temperature=temperature,
                    ),
                )
                raw_text = getattr(response, "text", None)
                validated = validate_gemini_response(raw_text)
                if validated is None:
                    _LOGGER.warning("Gemini response failed validation; falling back.")
                return validated
            except Exception as exc:
                # Never log prompt details or API keys.
                _LOGGER.warning(
                    "Gemini request failed safely (%s, attempt %d/%d).",
                    exc.__class__.__name__,
                    attempt + 1,
                    attempts,
                )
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


_DEFAULT_GEMINI_PROVIDER = GeminiProvider()


def get_gemini_provider() -> GeminiProvider:
    return _DEFAULT_GEMINI_PROVIDER
