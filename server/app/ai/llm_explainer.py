"""Optional Gemini / Groq incident explainer (never controls device actions)."""

from __future__ import annotations

import os

from app.ai.gemini_provider import get_gemini_provider
from app.ai.groq_provider import get_groq_provider


def explain_incident_optional(
    *,
    category: str,
    app_name: str,
    window_title: str,
    domain: str | None,
    risk_score: int,
    provider: str = "none",
) -> str | None:
    """Return a short human-readable explanation using Gemini or Groq if configured, else None.

    Never called per activity event; never triggers or blocks automated device commands.
    """
    prov = (provider or os.environ.get("LLM_PROVIDER", "none")).strip().lower()
    if prov not in {"gemini", "groq"}:
        return None

    payload = {
        "category": category,
        "app_name": app_name,
        "window_title": window_title,
        "domain": domain,
        "risk_score": risk_score,
    }
    if prov == "gemini":
        return get_gemini_provider().explain_incident(payload)
    return get_groq_provider().explain_incident(payload)
