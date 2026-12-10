"""Optional Gemini / Groq incident explainer (never controls device actions)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any


def explain_incident_optional(
    *,
    category: str,
    app_name: str,
    window_title: str,
    domain: str | None,
    risk_score: int,
    provider: str = "none",
) -> str | None:
    """Return a short human-readable explanation using Groq or Gemini if configured, else None.

    Never called per activity event; never triggers or blocks automated device commands.
    """
    prov = (provider or os.environ.get("LLM_PROVIDER", "none")).strip().lower()
    if prov not in {"gemini", "groq"}:
        return None

    prompt = (
        f"In 2 short sentences for a college lab administrator, explain why this lab alert occurred "
        f"(no PII): category={category}, app={app_name}, domain={domain or 'none'}, "
        f"title={window_title[:120]}, risk_score={risk_score}/100."
    )

    try:
        if prov == "groq":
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

        if prov == "gemini":
            api_key = os.environ.get("GEMINI_API_KEY", "").strip()
            if not api_key:
                return None
            model = os.environ.get("GEMINI_MODEL", "gemini-1.5-flash")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
            req = urllib.request.Request(
                url,
                data=json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return str(data["candidates"][0]["content"]["parts"][0]["text"]).strip()
    except (urllib.error.URLError, KeyError, IndexError, ValueError, TimeoutError):
        return None
    return None
