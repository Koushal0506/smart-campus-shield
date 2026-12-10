"""Centralized AI Orchestrator managing local ML, risk, OCR helpers, and optional LLM providers."""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import logging
import threading
import time
from typing import Any, Callable

from app.ai.anomaly import evaluate_device_anomaly
from app.ai.gemini_provider import GeminiProvider, get_gemini_provider
from app.ai.groq_provider import GroqProvider, get_groq_provider
from app.ai.llm_explainer import explain_incident_optional
from app.ai.title_analyzer import analyze_title_and_domain

_LOGGER = logging.getLogger("scs.ai.orchestrator")

SUPPORTED_AI_TASKS: frozenset[str] = frozenset(
    {
        "classify_activity",
        "detect_anomaly",
        "risk_analysis",
        "explain_incident",
        "summarize_report",
        "pattern_summary",
        "admin_recommendations",
        "admin_qa",
        "ocr_postprocess",
        "immediate_security_decision",
    }
)

TASK_ROUTING_PLAN: dict[str, str] = {
    "classify_activity": "local_ml",
    "detect_anomaly": "isolation_forest",
    "risk_analysis": "risk_engine",
    "ocr_postprocess": "ocr_matcher",
    "immediate_security_decision": "local_rules_and_ml",
    "explain_incident": "external_llm",
    "summarize_report": "external_llm",
    "pattern_summary": "external_llm",
    "admin_recommendations": "external_llm",
    "admin_qa": "external_llm",
}


class AIOrchestrator:
    """Unified router for all AI/ML/LLM tasks with provider toggles, fallbacks, and dedupe cache."""

    def __init__(
        self,
        *,
        enabled_providers: dict[str, bool] | None = None,
        primary_llm: str = "none",
        fallback_llm: str = "none",
        cache_max_size: int = 256,
        llm_fn: Callable[..., str | None] = explain_incident_optional,
        gemini_provider: GeminiProvider | None = None,
        groq_provider: GroqProvider | None = None,
    ) -> None:
        self.enabled_providers: dict[str, bool] = {
            "local_ml": True,
            "isolation_forest": True,
            "risk_engine": True,
            "ocr_matcher": True,
            "gemini": True,
            "groq": True,
        }
        if enabled_providers:
            self.enabled_providers.update(enabled_providers)
        self.primary_llm = primary_llm
        self.fallback_llm = fallback_llm
        self._llm_fn = llm_fn
        self._gemini = gemini_provider or get_gemini_provider()
        self._groq = groq_provider or get_groq_provider()
        self._cache_max_size = max(16, int(cache_max_size))
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self._last_provider_by_task: dict[str, str] = {}
        self._provider_usage_counts: dict[str, int] = {}

    def set_provider_enabled(self, provider: str, enabled: bool) -> None:
        self.enabled_providers[provider] = bool(enabled)

    def configure_llm_routing(self, *, primary_llm: str = "none", fallback_llm: str = "none") -> None:
        """Update administrator-preferred primary and fallback external LLM providers."""
        valid = {"none", "gemini", "groq"}
        self.primary_llm = primary_llm if primary_llm in valid else "none"
        self.fallback_llm = fallback_llm if fallback_llm in valid else "none"

    def get_provider_availability(self) -> dict[str, dict[str, Any]]:
        """Return accurate availability status for every local and external AI service."""
        gemini_cfg = self._gemini.is_configured()
        groq_cfg = self._groq.is_configured()
        return {
            "local_ml": {
                "enabled": self.enabled_providers.get("local_ml", True),
                "configured": True,
                "available": self.enabled_providers.get("local_ml", True),
                "role": "Activity classification (TF-IDF + Logistic Regression)",
            },
            "isolation_forest": {
                "enabled": self.enabled_providers.get("isolation_forest", True),
                "configured": True,
                "available": self.enabled_providers.get("isolation_forest", True),
                "role": "Anomaly detection (Isolation Forest)",
            },
            "risk_engine": {
                "enabled": self.enabled_providers.get("risk_engine", True),
                "configured": True,
                "available": self.enabled_providers.get("risk_engine", True),
                "role": "Risk calculation (0-100)",
            },
            "ocr_matcher": {
                "enabled": self.enabled_providers.get("ocr_matcher", True),
                "configured": True,
                "available": self.enabled_providers.get("ocr_matcher", True),
                "role": "Timetable extraction (Tesseract OCR)",
            },
            "gemini": {
                "enabled": self.enabled_providers.get("gemini", True),
                "configured": gemini_cfg,
                "available": self.enabled_providers.get("gemini", True) and gemini_cfg,
                "role": "External LLM (Google Gemini)",
            },
            "groq": {
                "enabled": self.enabled_providers.get("groq", True),
                "configured": groq_cfg,
                "available": self.enabled_providers.get("groq", True) and groq_cfg,
                "role": "External LLM (Groq)",
            },
        }

    def get_routing_stats(self) -> dict[str, Any]:
        """Return recorded provider usage counts and last provider per task."""
        with self._lock:
            return {
                "primary_llm": self.primary_llm,
                "fallback_llm": self.fallback_llm,
                "last_provider_by_task": dict(self._last_provider_by_task),
                "provider_usage_counts": dict(self._provider_usage_counts),
            }

    def _cache_key(self, task_type: str, payload: dict[str, Any]) -> str:
        raw = json.dumps({"task": task_type, "payload": payload}, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _get_cached(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            val = self._cache.get(key)
            if val is not None:
                self._cache.move_to_end(key)
                return dict(val)
        return None

    def _put_cached(self, key: str, result: dict[str, Any]) -> None:
        with self._lock:
            self._cache[key] = dict(result)
            self._cache.move_to_end(key)
            while len(self._cache) > self._cache_max_size:
                self._cache.popitem(last=False)

    def dispatch(
        self,
        task_type: str,
        payload: dict[str, Any],
        *,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Route an AI task to the appropriate local or optional external provider."""
        if task_type not in SUPPORTED_AI_TASKS:
            raise ValueError(f"Unsupported AI task: {task_type}")

        # Avoid caching tasks carrying live callables (detect_anomaly) or mutable DB handles.
        cacheable = use_cache and task_type in {
            "classify_activity",
            "explain_incident",
            "summarize_report",
            "pattern_summary",
            "admin_recommendations",
            "admin_qa",
            "ocr_postprocess",
        }
        ckey = self._cache_key(task_type, payload) if cacheable else ""
        if cacheable:
            hit = self._get_cached(ckey)
            if hit is not None:
                hit["cached"] = True
                return hit

        t0 = time.perf_counter()
        try:
            if task_type == "classify_activity":
                res = self._handle_classify(payload)
            elif task_type == "detect_anomaly":
                res = self._handle_anomaly(payload)
            elif task_type == "risk_analysis":
                res = self._handle_risk(payload)
            elif task_type == "explain_incident":
                res = self._handle_explain_incident(payload)
            elif task_type == "summarize_report":
                res = self._handle_summarize_report(payload)
            elif task_type == "pattern_summary":
                res = self._handle_pattern_summary(payload)
            elif task_type == "admin_recommendations":
                res = self._handle_admin_recommendations(payload)
            elif task_type == "admin_qa":
                res = self._handle_admin_qa(payload)
            elif task_type == "immediate_security_decision":
                res = self._handle_immediate_security_decision(payload)
            else:
                res = self._handle_ocr_postprocess(payload)

            provider_used = str(res.get("provider") or "unknown")
            res["task"] = task_type
            res["generated_by"] = provider_used
            res["cached"] = False
            res["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            with self._lock:
                self._last_provider_by_task[task_type] = provider_used
                self._provider_usage_counts[provider_used] = self._provider_usage_counts.get(provider_used, 0) + 1
            _LOGGER.info(
                "AI task=%s provider=%s outcome=success cached=%s latency_ms=%.2f",
                task_type,
                provider_used,
                res["cached"],
                res["latency_ms"],
            )
            if cacheable:
                self._put_cached(ckey, res)
            return res
        except Exception as exc:
            _LOGGER.error("AI task=%s failed safely: %s", task_type, exc.__class__.__name__)
            return {
                "ok": False,
                "task": task_type,
                "provider": "none",
                "error": str(exc),
                "cached": False,
            }

    def _handle_classify(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled_providers.get("local_ml", True):
            return {
                "ok": True,
                "provider": "disabled",
                "model_available": False,
                "label": "unknown",
                "confidence": 0.0,
                "needs_review": True,
                "explanation": "Local ML classifier is disabled.",
            }
        res = analyze_title_and_domain(
            app_name=payload.get("app_name"),
            window_title=payload.get("window_title"),
            domain=payload.get("domain"),
            confidence_threshold=float(payload.get("confidence_threshold", 0.65)),
        )
        res["ok"] = True
        res["provider"] = "local_ml"
        return res

    def _handle_anomaly(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled_providers.get("isolation_forest", True):
            return {"ok": True, "provider": "disabled", "anomaly": False, "reason": "provider_disabled"}
        res = evaluate_device_anomaly(
            payload.get("samples") or [],
            is_restricted_fn=payload.get("is_restricted_fn"),
            off_hours_fn=payload.get("off_hours_fn"),
            outside_schedule_fn=payload.get("outside_schedule_fn"),
        )
        res["ok"] = True
        res["provider"] = "isolation_forest"
        return res

    def _handle_risk(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled_providers.get("risk_engine", True):
            return {"ok": True, "provider": "disabled", "risk_score": 0, "risk_factors": []}
        from app.services.detection_service import compute_risk_score

        score, factors = compute_risk_score(
            category=str(payload.get("category") or "game"),
            accumulated_seconds=int(payload.get("accumulated_seconds", 10)),
            prior_incidents_24h=int(payload.get("prior_incidents_24h", 0)),
            off_hours=bool(payload.get("off_hours", False)),
            practical_session=bool(payload.get("practical_session", False)),
            anomaly_flagged=bool(payload.get("anomaly_flagged", False)),
        )
        return {"ok": True, "provider": "risk_engine", "risk_score": score, "risk_factors": factors}

    def _handle_immediate_security_decision(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Make immediate security decisions strictly via local rules and ML, never external LLMs."""
        rule_hit = bool(payload.get("rule_matched", False))
        risk_score = int(payload.get("risk_score", 0) or 0)
        ml_conf = float(payload.get("ml_confidence", 0.0) or 0.0)
        threshold = float(payload.get("confidence_threshold", 0.65) or 0.65)
        create_incident = rule_hit or (risk_score >= 60 and ml_conf >= threshold)
        return {
            "ok": True,
            "provider": "local_rules_and_ml",
            "create_incident": create_incident,
            "needs_review": (not create_incident) and (risk_score >= 40 or ml_conf >= 0.45),
        }

    def _try_llm_with_fallback(self, payload: dict[str, Any], primary: str, fallback: str) -> tuple[str | None, str]:
        providers = {"gemini": self._gemini, "groq": self._groq}
        for cand in (primary, fallback):
            if cand in {"gemini", "groq"} and self.enabled_providers.get(cand, True):
                try:
                    if self._llm_fn is not explain_incident_optional:
                        text = self._llm_fn(
                            category=str(payload.get("category") or "policy"),
                            app_name=str(payload.get("app_name") or ""),
                            window_title=str(payload.get("window_title") or ""),
                            domain=payload.get("domain"),
                            risk_score=int(payload.get("risk_score", 0)),
                            provider=cand,
                        )
                    else:
                        prov = providers[cand]
                        text = prov.explain_incident(payload) if prov.is_configured() else None
                    if text:
                        return text, cand
                except Exception as exc:
                    _LOGGER.warning("LLM provider %s failed (%s); trying fallback.", cand, exc.__class__.__name__)
        return None, "local_fallback"

    def _handle_explain_incident(self, payload: dict[str, Any]) -> dict[str, Any]:
        base = str(payload.get("base_explanation") or "Detected policy or AI threshold match.")
        primary = str(payload.get("llm_provider") or self.primary_llm or "none")
        fallback = str(payload.get("fallback_provider") or self.fallback_llm or "none")
        llm_text, used_prov = self._try_llm_with_fallback(payload, primary, fallback)
        return {
            "ok": True,
            "provider": used_prov,
            "explanation": llm_text or base,
            "fallback_used": llm_text is None,
        }

    def _dispatch_external_text(self, method_name: str, payload: dict[str, Any]) -> tuple[str | None, str | None]:
        """Try configured & enabled external LLM providers (primary -> fallback -> available)."""
        requested = str(payload.get("llm_provider") or "").strip().lower()
        candidates: list[str] = []
        for name in (requested, self.primary_llm, self.fallback_llm, "gemini", "groq"):
            if name in {"gemini", "groq"} and name not in candidates:
                candidates.append(name)

        providers = {"gemini": self._gemini, "groq": self._groq}
        for name in candidates:
            if not self.enabled_providers.get(name, True):
                continue
            if payload.get(f"use_{name}") is False:
                continue
            prov = providers[name]
            if not prov.is_configured():
                continue
            try:
                text = getattr(prov, method_name)(payload)
                if text:
                    return text, name
            except Exception as exc:
                _LOGGER.warning("External provider %s failed (%s); trying fallback.", name, exc.__class__.__name__)
        return None, None

    def _handle_summarize_report(self, payload: dict[str, Any]) -> dict[str, Any]:
        title = str(payload.get("title") or "Report")
        summary = payload.get("summary") or {}
        row_count = int(summary.get("row_count", 0))
        total_inc = int(summary.get("total_incidents", row_count))
        fallback_text = (
            f"{title}: {total_inc} incident(s) across {row_count} row(s) "
            f"({summary.get('window_start', 'N/A')} to {summary.get('window_end', 'N/A')})."
        )
        ext_text, ext_prov = self._dispatch_external_text("summarize_security_report", payload)
        if ext_text and ext_prov:
            return {"ok": True, "provider": ext_prov, "summary_text": ext_text, "fallback_used": False}
        return {"ok": True, "provider": "local_summary", "summary_text": fallback_text, "fallback_used": True}

    def _handle_pattern_summary(self, payload: dict[str, Any]) -> dict[str, Any]:
        patterns = list(payload.get("patterns") or [])
        ext_text, ext_prov = self._dispatch_external_text("summarize_activity_patterns", payload)
        if ext_text and ext_prov:
            return {"ok": True, "provider": ext_prov, "summary_text": ext_text, "fallback_used": False}
        if not patterns:
            fallback_text = "No recurring suspicious activity patterns observed."
        else:
            top = patterns[0]
            fallback_text = (
                f"Observed {len(patterns)} activity pattern(s); top category "
                f"{top.get('category', 'unknown')} ({top.get('count', 0)} event(s))."
            )
        return {"ok": True, "provider": "local_summary", "summary_text": fallback_text, "fallback_used": True}

    def _handle_admin_recommendations(self, payload: dict[str, Any]) -> dict[str, Any]:
        ext_text, ext_prov = self._dispatch_external_text("recommend_admin_actions", payload)
        if ext_text and ext_prov:
            return {"ok": True, "provider": ext_prov, "recommendations": ext_text, "fallback_used": False}
        category = str(payload.get("category") or "policy")
        fallback_text = (
            f"Review {category} policy rules, verify active lab timetable assignments, "
            "and confirm student consent notices are visible."
        )
        return {
            "ok": True,
            "provider": "local_recommendations",
            "recommendations": fallback_text,
            "fallback_used": True,
        }

    def _handle_admin_qa(self, payload: dict[str, Any]) -> dict[str, Any]:
        question = str(payload.get("question") or "").strip()
        stats = payload.get("stats") or {}
        if not question:
            return {"ok": True, "provider": "local_qa", "answer": "Please provide a question.", "fallback_used": True}
        ext_text, ext_prov = self._dispatch_external_text("answer_admin_question", payload)
        if ext_text and ext_prov:
            return {"ok": True, "provider": ext_prov, "answer": ext_text, "fallback_used": False}
        answer = (
            f"Current system snapshot: {stats.get('total_computers', 0)} computers "
            f"({stats.get('online_computers', 0)} online), {stats.get('active_incidents', 0)} active incidents."
        )
        return {"ok": True, "provider": "local_qa", "answer": answer, "fallback_used": True}

    def _handle_ocr_postprocess(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled_providers.get("ocr_matcher", True):
            return {"ok": True, "provider": "disabled", "entries": payload.get("entries") or []}
        entries = list(payload.get("entries") or [])
        low_conf = sum(1 for e in entries if e.get("confidence_level") == "Low")
        return {
            "ok": True,
            "provider": "ocr_matcher",
            "entry_count": len(entries),
            "low_confidence_count": low_conf,
            "requires_human_approval": True,
        }


_DEFAULT_ORCHESTRATOR = AIOrchestrator()


def get_ai_orchestrator() -> AIOrchestrator:
    return _DEFAULT_ORCHESTRATOR


def orchestrate_ai_classification(
    *,
    app_name: str | None,
    window_title: str | None,
    domain: str | None,
    confidence_threshold: float = 0.65,
) -> dict[str, Any]:
    """Run local ML title + domain classification through the centralized orchestrator."""
    return _DEFAULT_ORCHESTRATOR.dispatch(
        "classify_activity",
        {
            "app_name": app_name,
            "window_title": window_title,
            "domain": domain,
            "confidence_threshold": confidence_threshold,
        },
        use_cache=False,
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
    """Enhance explanation with optional Gemini/Groq via orchestrator for significant incidents only."""
    if risk_score >= 60 and llm_provider in {"gemini", "groq"}:
        res = _DEFAULT_ORCHESTRATOR.dispatch(
            "explain_incident",
            {
                "category": category,
                "app_name": app_name,
                "window_title": window_title,
                "domain": domain,
                "risk_score": risk_score,
                "base_explanation": base_explanation,
                "llm_provider": llm_provider,
                "fallback_provider": "groq" if llm_provider == "gemini" else "gemini",
            },
        )
        return str(res.get("explanation") or base_explanation)
    return base_explanation
