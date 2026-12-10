"""Standalone live smoke test for Google Gemini integration (uses real GEMINI_API_KEY).

Run manually outside pytest:
    cd d:\\KOUSHAL\\Study_Material\\Cyber\\smart-campus-shield\\server
    .\\.venv\\Scripts\\python.exe tools\\test_gemini_live.py
"""

from __future__ import annotations

import os
from pathlib import Path
import sys

from dotenv import load_dotenv

SERVER_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SERVER_DIR))
load_dotenv(SERVER_DIR / ".env")

from app.ai.gemini_provider import get_gemini_provider
from app.ai.orchestrator import AIOrchestrator


def main() -> int:
    provider = get_gemini_provider()
    if not provider.is_configured():
        print("GEMINI_API_KEY is not set in server/.env. Skipping live Gemini test.")
        return 1

    print(f"Testing Gemini live with model={provider.model}, timeout={provider.timeout_seconds}s ...")
    orch = AIOrchestrator(primary_llm="gemini", gemini_provider=provider)

    res = orch.dispatch(
        "explain_incident",
        {
            "category": "game",
            "app_name": "chrome.exe",
            "domain": "poki.com",
            "window_title": "Free Online Games - Poki",
            "risk_score": 82,
            "base_explanation": "Restricted gaming domain detected during lab session.",
            "llm_provider": "gemini",
        },
        use_cache=False,
    )
    print("explain_incident ->", res)

    summary = orch.dispatch(
        "summarize_report",
        {
            "title": "Weekly Lab Security Report",
            "report_type": "weekly",
            "summary": {
                "row_count": 12,
                "total_incidents": 18,
                "resolved_incidents": 15,
                "unresolved_incidents": 3,
                "window_start": "2026-12-03",
                "window_end": "2026-12-10",
            },
        },
        use_cache=False,
    )
    print("summarize_report ->", summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
