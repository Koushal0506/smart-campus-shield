"""AI Orchestrator: coordinates rule engine, TF-IDF title/domain classifier, IsolationForest, and optional LLM."""

from __future__ import annotations

from typing import Any

from app.ai.llm_explainer import explain_incident_optional
from app.ai.title_analyzer import analyze_title_and_domain


def orchestrate_ai_classification(
    *,
    app_name: str | None,
    window_title: str | None,
    domain: str | None,
    confidence_threshold: float = 0.65,
) -> dict[str, Any]:
    """Run local ML title + domain classification without external LLM calls."""
    return analyze_title_and_domain(
        app_name=app_name,
        window_title=window_title,
        domain=domain,
        confidence_threshold=confidence_threshold,
    )


def generate_significant_incident_explanation(
    *,
    category: str,
    app_name: str,
    window_title: str,
    domain: str | None,
    risk_score: int,
    base_explanation: str,
    llm_provider: str = "none",
) -> str:
    """Enhance explanation with optional Gemini/Groq for significant incidents only."""
    if risk_score >= 60 and llm_provider in {"gemini", "groq"}:
        llm_text = explain_incident_optional(
            category=category,
            app_name=app_name,
            window_title=window_title,
            domain=domain,
            risk_score=risk_score,
            provider=llm_provider,
        )
        if llm_text:
            return llm_text
    return base_explanation
