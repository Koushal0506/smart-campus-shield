"""Optional Gemini / Groq incident explainer (never controls device actions)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from app.ai.gemini_provider import get_gemini_provider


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

    if prov == "gemini":
        return get_gemini_provider().explain_incident(
            {
                "category": category,
                "app_name": app_name,
                "window_title": window_title,
                "domain": domain,
                "risk_score": risk_score,
            }
        )

    prompt = (
        f"In 2 short sentences for a college lab administrator, explain why this lab alert occurred "
        f"(no PII): category={category}, app={app_name}, domain={domain or 'none'}, "
        f"title={window_title[:120]}, risk_score={risk_score}/100."
    )

    try:
        api_key = os.environ.get("GROQ_API_KEY", "").strip()
        if not api_key:
            return None
        req = urllib.request.Request(
            "https://api.groq.com/openai/v1/chat/completions",
            data=json.dumps(
                {
                    "model": os.environ.get("GROQ_MODEL", "llama-3.1-8b-instant"),
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 120,
                    "temperature": 0.2,
                }
            ).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return str(data["choices"][0]["message"]["content"]).strip()
    except (urllib.error.URLError, KeyError, IndexError, ValueError, TimeoutError):
        return None
