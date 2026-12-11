"""Real-time rule-based and AI detection engine with immediate incident creation and cooldown."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
from typing import Any
from pymongo import ASCENDING
from pymongo.database import Database

from app.ai.anomaly import evaluate_device_anomaly
from app.ai.classifier import build_feature_text
from app.ai.orchestrator import (
    generate_significant_incident_explanation,
    orchestrate_ai_classification,
)
from app.models.db import get_db
from app.routes.realtime import emit_incident_notification
from app.security.validators import ValidationError, require_string, validate_choice
from app.services.email_service import queue_incident_notification
from app.services.incident_service import resolve_incident_assignee

_LOGGER = logging.getLogger(__name__)
_SEED_RULES_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "seed" / "restricted_rules_seed.json"
_DETECTION_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scs-detect")

RESTRICTED_CATEGORIES: tuple[str, ...] = (
    "game",
    "entertainment",
    "social",
    "adult",
    "proxy_vpn",
    "malicious",
)

_CATEGORY_WEIGHTS: dict[str, int] = {
    "malicious": 45,
    "adult": 40,
    "proxy_vpn": 35,
    "game": 25,
    "social": 20,
    "entertainment": 15,
}


def get_detection_settings(db: Database | None = None) -> dict[str, Any]:
    """Read configurable real-time detection and auto-response settings."""
    target_db = db if db is not None else get_db()
    defaults: dict[str, Any] = {
        "cooldown_minutes": 10,
        "off_hours_start": 18,
        "off_hours_end": 8,
        "practical_mode_labs": [],
        "burst_unique_apps_threshold": 8,
        "ai_confidence_threshold": 0.65,
        "restricted_categories": list(RESTRICTED_CATEGORIES),
        "auto_close_tabs_enabled": True,
        "warn_before_close": True,
        "llm_provider": "none",
        "llm_fallback_provider": "none",
        "notification_min_severity": "low",
        "notification_cooldown_minutes": 10,
        "category_policies": {
            "game": "BLOCK",
            "malicious": "BLOCK",
            "proxy_vpn": "BLOCK",
            "adult": "BLOCK",
            "entertainment": "REVIEW",
            "social": "ALLOW",
            "unknown": "REVIEW",
            "safe": "ALLOW",
        },
    }
    doc = target_db["settings"].find_one({"key": "detection_config"})
    if doc and isinstance(doc.get("value"), dict):
        defaults.update(doc["value"])
    return defaults


def update_detection_settings(updates: dict[str, Any], db: Database | None = None) -> dict[str, Any]:
    """Persist validated detection & auto-response settings."""
    target_db = db if db is not None else get_db()
    current = get_detection_settings(target_db)
    current.update(updates)
    target_db["settings"].update_one(
        {"key": "detection_config"},
        {"$set": {"key": "detection_config", "value": current, "updated_at": datetime.now(timezone.utc)}},
        upsert=True,
    )
    return current


def seed_restricted_rules(db: Database | None = None) -> dict[str, int]:
    """Load curated restricted domains and apps into MongoDB idempotently."""
    target_db = db if db is not None else get_db()
    if not _SEED_RULES_PATH.exists():
        return {"domains": 0, "apps": 0}
    data = json.loads(_SEED_RULES_PATH.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    d_count = 0
    a_count = 0

    for item in data.get("restricted_domains", []):
        dom = str(item["domain"]).strip().lower()
        cat = str(item["category"]).strip()
        res = target_db["restricted_domains"].update_one(
            {"domain": dom},
            {"$setOnInsert": {"domain": dom, "category": cat, "created_at": now}},
            upsert=True,
        )
        if res.upserted_id is not None:
            d_count += 1

    for item in data.get("restricted_apps", []):
        app = str(item["app_name"]).strip().lower()
        cat = str(item["category"]).strip()
        res = target_db["restricted_apps"].update_one(
            {"app_name": app},
            {"$setOnInsert": {"app_name": app, "category": cat, "created_at": now}},
            upsert=True,
        )
        if res.upserted_id is not None:
            a_count += 1

    return {"domains": d_count, "apps": a_count}


def add_restricted_domain(domain: Any, category: Any, db: Database | None = None) -> None:
    """Validate and add a restricted domain rule."""
    target_db = db if db is not None else get_db()
    clean_dom = require_string(domain, "domain", min_len=3, max_len=253).lower()
    clean_cat = validate_choice(category, RESTRICTED_CATEGORIES, "category")
    target_db["restricted_domains"].update_one(
        {"domain": clean_dom},
        {"$set": {"domain": clean_dom, "category": clean_cat, "updated_at": datetime.now(timezone.utc)}},
        upsert=True,
    )


def add_restricted_app(app_name: Any, category: Any, db: Database | None = None) -> None:
    """Validate and add a restricted application process rule."""
    target_db = db if db is not None else get_db()
    clean_app = require_string(app_name, "app_name", min_len=2, max_len=128).lower()
    clean_cat = validate_choice(category, RESTRICTED_CATEGORIES, "category")
    target_db["restricted_apps"].update_one(
        {"app_name": clean_app},
        {"$set": {"app_name": clean_app, "category": clean_cat, "updated_at": datetime.now(timezone.utc)}},
        upsert=True,
    )


def add_lab_whitelist(lab_code: Any, item_type: Any, value: Any, subject: Any = "", db: Database | None = None) -> None:
    """Add a lab-specific or subject-specific whitelist exception."""
    target_db = db if db is not None else get_db()
    clean_lab = require_string(lab_code, "lab_code", min_len=1, max_len=64)
    clean_type = validate_choice(item_type, ("domain", "app_name"), "item_type")
    clean_val = require_string(value, "value", min_len=2, max_len=253).lower()
    clean_subj = require_string(subject or "", "subject", min_len=0, max_len=100)
    target_db["lab_whitelists"].update_one(
        {"lab_code": clean_lab, "item_type": clean_type, "value": clean_val},
        {
            "$set": {
                "lab_code": clean_lab,
                "item_type": clean_type,
                "value": clean_val,
                "subject": clean_subj,
                "updated_at": datetime.now(timezone.utc),
            }
        },
        upsert=True,
    )


def _is_whitelisted(sample: dict[str, Any], db: Database) -> bool:
    """Return True if the sample's app or domain is whitelisted for its lab."""
    lab_code = str(sample.get("lab_code") or "")
    app_name = str(sample.get("app_name") or "").lower()
    domain = str(sample.get("domain") or "").lower()
    reg_domain = str(sample.get("registrable_domain") or "").lower()

    if app_name and db["lab_whitelists"].find_one(
        {"lab_code": lab_code, "item_type": "app_name", "value": app_name}
    ):
        return True
    for candidate in {d for d in (domain, reg_domain) if d}:
        if db["lab_whitelists"].find_one(
            {"lab_code": lab_code, "item_type": "domain", "value": candidate}
        ):
            return True
    return False


def _match_deterministic_rule(sample: dict[str, Any], db: Database) -> tuple[str, str] | None:
    """Match sample against restricted_domains and restricted_apps. Returns (category, matched_rule) or None."""
    app_name = str(sample.get("app_name") or "").lower()
    if app_name:
        app_rule = db["restricted_apps"].find_one({"app_name": app_name})
        if app_rule:
            return str(app_rule["category"]), f"app:{app_name}"

    domain = str(sample.get("domain") or "").lower()
    reg_domain = str(sample.get("registrable_domain") or "").lower()
    for candidate in [d for d in (domain, reg_domain) if d]:
        dom_rule = db["restricted_domains"].find_one({"domain": candidate, "enabled": {"$ne": False}})
        if dom_rule:
            return str(dom_rule["category"]), f"domain:{candidate}"
    return None


def _is_off_hours(ts: datetime, cfg: dict[str, Any]) -> bool:
    """Return True if timestamp hour falls outside configured academic hours."""
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    hour = ts.hour
    start_h = int(cfg.get("off_hours_start", 18))
    end_h = int(cfg.get("off_hours_end", 8))
    return hour >= start_h or hour < end_h


def compute_risk_score(
    *,
    category: str,
    accumulated_seconds: int,
    prior_incidents_24h: int,
    off_hours: bool,
    practical_session: bool,
    anomaly_flagged: bool,
) -> tuple[int, list[str]]:
    """Compute transparent 0-100 risk score and human-readable risk_factors."""
    score = 0
    factors: list[str] = []

    base = _CATEGORY_WEIGHTS.get(category, 20)
    score += base
    factors.append(f"Category '{category}' base severity (+{base})")

    dur_bonus = min(15, int((max(accumulated_seconds, 0) / 60.0) * 5))
    if dur_bonus > 0:
        score += dur_bonus
        factors.append(f"Activity interval {accumulated_seconds}s (+{dur_bonus})")

    rep_bonus = min(15, max(0, prior_incidents_24h) * 5)
    if rep_bonus > 0:
        score += rep_bonus
        factors.append(f"Repeated incidents in 24h: {prior_incidents_24h} (+{rep_bonus})")

    if off_hours:
        score += 10
        factors.append("Off-hours lab usage (+10)")

    if practical_session:
        score += 10
        factors.append("Active practical-session policy (+10)")

    if anomaly_flagged:
        score += 15
        factors.append("IsolationForest behavioral anomaly (+15)")

    return max(0, min(100, score)), factors


def evaluate_sample(sample: dict[str, Any], *, db: Database, cfg: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a single sample immediately: whitelists -> rules -> AI title/domain classifier."""
    if _is_whitelisted(sample, db):
        return {"restricted": False, "source": "whitelist", "confidence": 1.0, "explanation": "Whitelisted for lab."}

    active_categories = set(cfg.get("restricted_categories") or RESTRICTED_CATEGORIES)
    rule_hit = _match_deterministic_rule(sample, db)
    if rule_hit is not None:
        category, matched_rule = rule_hit
        if category in active_categories:
            return {
                "restricted": True,
                "category": category,
                "matched_rule": matched_rule,
                "source": "rule",
                "confidence": 1.0,
                "explanation": f"Matched policy rule '{matched_rule}' ({category}).",
                "needs_review": False,
            }

    # Rules did not decide this sample; run AI title + domain orchestrator.
    threshold = float(cfg.get("ai_confidence_threshold", 0.65))
    ai_res = orchestrate_ai_classification(
        app_name=sample.get("app_name"),
        window_title=sample.get("window_title"),
        domain=sample.get("domain"),
        confidence_threshold=threshold,
    )
    if not ai_res.get("model_available"):
        return {
            "restricted": False,
            "source": "none",
            "confidence": 0.0,
            "model_version": str(ai_res.get("model_version") or "unavailable"),
            "explanation": ai_res["explanation"],
        }

    if ai_res.get("needs_review"):
        text = build_feature_text(sample.get("app_name"), sample.get("window_title"), sample.get("domain"))
        db["ai_review_queue"].insert_one(
            {
                "device_id": sample.get("device_id"),
                "lab_code": sample.get("lab_code", ""),
                "app_name": sample.get("app_name", ""),
                "window_title": sample.get("window_title", ""),
                "domain": sample.get("domain"),
                "text": text,
                "predicted_label": ai_res["label"],
                "confidence": ai_res["confidence"],
                "explanation": ai_res["explanation"],
                "status": "needs_review",
                "created_at": datetime.now(timezone.utc),
            }
        )
        return {
            "restricted": False,
            "source": "needs_review",
            "confidence": ai_res["confidence"],
            "model_version": str(ai_res.get("model_version") or "latest"),
            "explanation": ai_res["explanation"],
            "needs_review": True,
        }

    label = str(ai_res["label"])
    if label != "safe" and label in active_categories:
        return {
            "restricted": True,
            "category": label,
            "matched_rule": f"ai:{label} ({ai_res['confidence']:.2f})",
            "source": "ai",
            "confidence": float(ai_res["confidence"]),
            "model_version": str(ai_res.get("model_version") or "latest"),
            "explanation": ai_res["explanation"],
            "needs_review": False,
        }

    return {
        "restricted": False,
        "source": "ai_safe",
        "confidence": float(ai_res["confidence"]),
        "model_version": str(ai_res.get("model_version") or "latest"),
        "explanation": ai_res["explanation"],
    }


def _issue_auto_close_tab(
    *,
    device_id: str,
    domain: str,
    incident_id: Any,
    category: str,
    warn_before_close: bool,
    db: Database,
) -> tuple[str, str | None]:
    """Queue constrained close_tab command via command_service and return (status, command_id)."""
    from app.services.command_service import issue_command

    system_actor = {"_id": None, "email": "auto-response@system", "role": "super_admin"}
    try:
        cmd = issue_command(
            device_id=device_id,
            command_type="close_tab",
            raw_params={
                "domain": domain,
                "incident_id": str(incident_id),
                "warn_before_close": bool(warn_before_close),
                "reason": f"Restricted {category} policy",
            },
            incident_id=incident_id,
            actor_user=system_actor,
            ip_address="auto-response",
            db=db,
        )
        return "queued", cmd["command_id"]
    except Exception as exc:
        _LOGGER.warning("Auto close_tab failed to queue for %s: %s", device_id, exc)
        return "failed_to_queue", None


def _issue_auto_block_domain(
    *,
    device_id: str,
    domain: str,
    incident_id: Any,
    db: Database,
) -> tuple[str, str | None]:
    """Queue block_domain command so the Chrome Extension enforces persistent blocking."""
    from app.services.command_service import issue_command

    system_actor = {"_id": None, "email": "auto-response@system", "role": "super_admin"}
    try:
        cmd = issue_command(
            device_id=device_id,
            command_type="block_domain",
            raw_params={"domain": domain},
            incident_id=incident_id,
            actor_user=system_actor,
            ip_address="auto-response",
            db=db,
        )
        return "auto_blocked", cmd["command_id"]
    except Exception as exc:
        _LOGGER.warning("Auto block_domain failed to queue for %s: %s", device_id, exc)
        return "failed_to_queue", None


def process_activity_batch(samples: list[dict[str, Any]], db: Database | None = None) -> list[dict[str, Any]]:
    """Process each activity event immediately in chronological order with event-ID dedupe & cooldown."""
    if not samples:
        return []

    target_db = db if db is not None else get_db()
    cfg = get_detection_settings(target_db)
    cooldown_minutes = int(cfg.get("cooldown_minutes", 10))
    practical_labs = set(cfg.get("practical_mode_labs") or [])
    ai_threshold = float(cfg.get("ai_confidence_threshold", 0.65))
    auto_close_enabled = bool(cfg.get("auto_close_tabs_enabled", True))
    warn_before_close = bool(cfg.get("warn_before_close", True))
    llm_provider = str(cfg.get("llm_provider", "none"))

    ordered = sorted(samples, key=lambda s: s["timestamp"])
    created_incidents: list[dict[str, Any]] = []

    device_id = ordered[0]["device_id"]
    recent_docs = list(
        target_db["activity"].find({"device_id": device_id}).sort("timestamp", ASCENDING).limit(50)
    )
    from app.services.timetable_service import get_active_entry

    def _outside_schedule(s: dict[str, Any]) -> bool:
        b = str(s.get("branch") or "")
        sec = str(s.get("section") or "")
        ts_val = s.get("timestamp")
        if not b or not sec or not isinstance(ts_val, datetime):
            return _is_off_hours(ts_val, cfg) if isinstance(ts_val, datetime) else False
        return get_active_entry(b, sec, str(s.get("lab_code") or ""), ts_val, db=target_db) is None

    anom_result = evaluate_device_anomaly(
        recent_docs,
        is_restricted_fn=lambda s: _match_deterministic_rule(s, target_db) is not None,
        off_hours_fn=lambda dt: _is_off_hours(dt, cfg),
        outside_schedule_fn=_outside_schedule,
    )
    anomaly_flagged = bool(anom_result.get("anomaly", False))
    anomaly_score = anom_result.get("score")
    anomaly_features = anom_result.get("features")

    for sample in ordered:
        ts = sample["timestamp"]
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        dur = int(sample.get("interval_seconds", 10))
        event_id = str(
            sample.get("idempotency_key")
            or f"{device_id}|{ts.isoformat()}|{sample.get('app_name', '')}"
        )

        # Prevent duplicate processing of the exact same activity event.
        if target_db["incidents"].find_one({"processed_event_ids": event_id}, {"_id": 1}) is not None:
            continue

        decision = evaluate_sample(sample, db=target_db, cfg=cfg)
        if not decision.get("restricted"):
            continue

        category = decision["category"]

        # Configurable incident cooldown prevents flooding while creating the first incident immediately.
        active_inc = target_db["incidents"].find_one(
            {
                "device_id": device_id,
                "category": category,
                "$or": [{"status": "open"}, {"cooldown_until": {"$gt": ts}}],
            }
        )
        now = datetime.now(timezone.utc)
        if active_inc is not None:
            target_db["incidents"].update_one(
                {"_id": active_inc["_id"]},
                {
                    "$inc": {"sample_count": 1},
                    "$addToSet": {"processed_event_ids": event_id},
                    "$set": {"last_activity_at": ts, "updated_at": now},
                },
            )
            continue

        prior_24h = target_db["incidents"].count_documents(
            {"device_id": device_id, "created_at": {"$gte": ts - timedelta(hours=24)}}
        )
        lab_code = sample.get("lab_code", "")
        risk_score, risk_factors = compute_risk_score(
            category=category,
            accumulated_seconds=dur,
            prior_incidents_24h=prior_24h,
            off_hours=_is_off_hours(ts, cfg),
            practical_session=lab_code in practical_labs,
            anomaly_flagged=anomaly_flagged,
        )
        severity = (
            "critical" if risk_score >= 80 else "high" if risk_score >= 60 else "medium" if risk_score >= 35 else "low"
        )
        assignee = resolve_incident_assignee(
            device_id=device_id,
            started_at=ts,
            db=target_db,
        )
        base_explanation = str(decision.get("explanation") or "")
        dev_doc = target_db["devices"].find_one(
            {"device_id": device_id},
            {"student_user_id": 1, "hostname": 1, "hostname_reported": 1},
        ) or {}
        device_name = str(dev_doc.get("hostname_reported") or dev_doc.get("hostname") or "")
        student_uid = str(dev_doc.get("student_user_id") or "")
        student_name = ""
        if student_uid:
            stu_doc = target_db["student_registrations"].find_one({"user_id": student_uid}, {"full_name": 1})
            if stu_doc:
                student_name = str(stu_doc.get("full_name") or "")
            else:
                usr_doc = target_db["users"].find_one({"user_id": student_uid}, {"name": 1})
                if usr_doc:
                    student_name = str(usr_doc.get("name") or "")

        inc_doc = {
            "device_id": device_id,
            "device_name": device_name or None,
            "student_user_id": student_uid or None,
            "student_name": student_name or None,
            "lab_code": lab_code,
            "branch": sample.get("branch", ""),
            "section": sample.get("section", ""),
            "app_name": str(sample.get("app_name") or ""),
            "window_title": str(sample.get("window_title") or ""),
            "domain": sample.get("domain"),
            "category": category,
            "severity": severity,
            "trigger_detail": f"{sample.get('app_name')} | {sample.get('domain') or sample.get('window_title')}",
            "matched_rule": decision["matched_rule"],
            "source": decision["source"],
            "ml_confidence": float(decision.get("confidence", 0.0)),
            "ml_model_version": str(decision.get("model_version") or "rule"),
            "ai_explanation": base_explanation,
            "ai_explanation_provider": "none",
            "ai_explanation_status": (
                "pending"
                if (risk_score >= 60 and str(cfg.get("llm_provider", "none")) in {"gemini", "groq"})
                else "not_requested"
            ),
            "ai_next_steps": "",
            "ai_next_steps_provider": "none",
            "anomaly_score": anomaly_score,
            "anomaly_features": anomaly_features,
            "started_at": ts,
            "last_activity_at": ts,
            "cooldown_until": ts + timedelta(minutes=cooldown_minutes),
            "status": "open",
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "sample_count": 1,
            "processed_event_ids": [event_id],
            "auto_response_status": "not_triggered",
            "auto_command_id": None,
            "block_status": "not_triggered",
            "block_command_id": None,
            "tab_close_result": None,
            "assigned_to": assignee["assigned_to"],
            "assigned_faculty_id": assignee["assigned_faculty_id"],
            "assigned_to_name": assignee["assigned_to_name"],
            "assigned_to_email": assignee["assigned_to_email"],
            "assignment_source": assignee["assignment_source"],
            "assignment_reason": assignee["assignment_reason"],
            "reassignment_history": [],
            "created_at": now,
            "updated_at": now,
        }
        res = target_db["incidents"].insert_one(inc_doc)
        inc_doc["_id"] = res.inserted_id

        # Trigger automatic block_domain + close_tab for qualifying domain policy / high-confidence AI hits.
        dom = str(sample.get("domain") or "").strip().lower()
        cat_policies = cfg.get("category_policies") or {}
        cat_policy = str(cat_policies.get(category, "BLOCK")).upper()
        qualifies_auto_block = (
            bool(dom)
            and cat_policy == "BLOCK"
            and decision["source"] in {"rule", "ai"}
            and not decision.get("needs_review")
            and (decision["source"] == "rule" or float(decision.get("confidence", 0.0)) >= ai_threshold)
        )
        if qualifies_auto_block:
            block_status, block_cmd_id = _issue_auto_block_domain(
                device_id=device_id,
                domain=dom,
                incident_id=inc_doc["_id"],
                db=target_db,
            )
            inc_doc["block_status"] = block_status
            inc_doc["block_command_id"] = block_cmd_id
            # Persist newly AI-detected prohibited domains into restricted_domains for cross-device sync.
            if decision["source"] == "ai":
                target_db["restricted_domains"].update_one(
                    {"domain": dom},
                    {
                        "$setOnInsert": {
                            "domain": dom,
                            "category": category,
                            "enabled": True,
                            "source": "ai",
                            "confidence": float(decision.get("confidence", 0.0)),
                            "risk_score": risk_score,
                            "reason": base_explanation,
                            "created_at": now,
                        }
                    },
                    upsert=True,
                )

            update_fields: dict[str, Any] = {
                "block_status": block_status,
                "block_command_id": block_cmd_id,
            }
            if auto_close_enabled:
                resp_status, auto_cmd_id = _issue_auto_close_tab(
                    device_id=device_id,
                    domain=dom,
                    incident_id=inc_doc["_id"],
                    category=category,
                    warn_before_close=warn_before_close,
                    db=target_db,
                )
                inc_doc["auto_response_status"] = resp_status
                inc_doc["auto_command_id"] = auto_cmd_id
                update_fields["auto_response_status"] = resp_status
                update_fields["auto_command_id"] = auto_cmd_id

            target_db["incidents"].update_one({"_id": inc_doc["_id"]}, {"$set": update_fields})

        created_incidents.append(inc_doc)
        emit_incident_notification(inc_doc)
        queue_incident_notification(inc_doc, db=target_db)

        llm_provider = str(cfg.get("llm_provider", "none"))
        llm_fallback = str(cfg.get("llm_fallback_provider", "none"))
        # Enrich significant incidents with optional LLM explanation asynchronously so
        # an unavailable or slow external LLM never delays real-time detection.
        if risk_score >= 60 and llm_provider in {"gemini", "groq"}:
            _enqueue_llm_enrichment(
                incident_id=inc_doc["_id"],
                category=category,
                app_name=str(sample.get("app_name") or ""),
                window_title=str(sample.get("window_title") or ""),
                domain=sample.get("domain"),
                risk_score=risk_score,
                base_explanation=base_explanation,
                llm_provider=llm_provider,
                fallback_provider=llm_fallback,
            )

    return created_incidents


def enrich_incident_ai_explanation(
    incident_doc: dict[str, Any],
    *,
    llm_provider: str,
    fallback_provider: str = "none",
    db: Database | None = None,
    orchestrator: Any | None = None,
) -> dict[str, Any]:
    """Generate advisory AI explanation & next steps without altering verified detection fields."""
    target_db = db if db is not None else get_db()
    incident_id = incident_doc.get("_id")
    base_explanation = str(incident_doc.get("ai_explanation") or "")
    category = str(incident_doc.get("category") or "policy")
    risk_score = int(incident_doc.get("risk_score", 0) or 0)

    try:
        from app.ai.orchestrator import get_ai_orchestrator

        orch = orchestrator if orchestrator is not None else get_ai_orchestrator()
        sanitized_payload = {
            "category": category,
            "app_name": str(incident_doc.get("app_name") or ""),
            "window_title": str(incident_doc.get("window_title") or "")[:120],
            "domain": incident_doc.get("domain"),
            "risk_score": risk_score,
            "risk_factors": list(incident_doc.get("risk_factors") or []),
            "source": str(incident_doc.get("source") or "rule"),
            "lab": str(incident_doc.get("lab_code") or ""),
            "base_explanation": base_explanation,
            "llm_provider": llm_provider,
            "fallback_provider": fallback_provider,
        }
        exp_res = orch.dispatch("explain_incident", sanitized_payload, use_cache=False)
        rec_res = orch.dispatch("admin_recommendations", sanitized_payload, use_cache=False)

        exp_provider = str(exp_res.get("provider") or "local_fallback")
        exp_text = str(exp_res.get("explanation") or base_explanation)
        next_steps = str(rec_res.get("recommendations") or "")
        next_steps_provider = str(rec_res.get("provider") or "local_recommendations")
        status = "generated" if exp_provider in {"gemini", "groq"} else "fallback"

        updates = {
            "ai_explanation": exp_text,
            "ai_explanation_provider": exp_provider,
            "ai_explanation_status": status,
            "ai_next_steps": next_steps,
            "ai_next_steps_provider": next_steps_provider,
            "updated_at": datetime.now(timezone.utc),
        }
        if incident_id is not None:
            target_db["incidents"].update_one({"_id": incident_id}, {"$set": updates})
        return updates
    except Exception as exc:
        _LOGGER.warning("AI explanation enrichment failed safely (%s).", exc.__class__.__name__)
        updates = {
            "ai_explanation_provider": "none",
            "ai_explanation_status": "failed",
            "updated_at": datetime.now(timezone.utc),
        }
        if incident_id is not None:
            target_db["incidents"].update_one({"_id": incident_id}, {"$set": updates})
        return updates


def _enqueue_llm_enrichment(
    *,
    incident_id: Any,
    category: str,
    app_name: str,
    window_title: str,
    domain: str | None,
    risk_score: int,
    base_explanation: str,
    llm_provider: str,
    fallback_provider: str = "none",
) -> None:
    incident_stub = {
        "_id": incident_id,
        "category": category,
        "app_name": app_name,
        "window_title": window_title,
        "domain": domain,
        "risk_score": risk_score,
        "ai_explanation": base_explanation,
    }
    _DETECTION_EXECUTOR.submit(
        enrich_incident_ai_explanation,
        incident_stub,
        llm_provider=llm_provider,
        fallback_provider=fallback_provider,
    )


def _run_detection_safe(samples: list[dict[str, Any]]) -> None:
    """Background worker wrapper isolating detection exceptions from HTTP ingest."""
    try:
        process_activity_batch(samples)
    except Exception:
        _LOGGER.exception("Background detection failed for batch of %d samples.", len(samples))


def enqueue_detection_batch(samples: list[dict[str, Any]]) -> None:
    """Submit validated activity samples to the background detection executor."""
    if not samples:
        return
    _DETECTION_EXECUTOR.submit(_run_detection_safe, list(samples))
