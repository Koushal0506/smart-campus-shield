"""Rule-based detection engine, 2-minute continuous streak tracker, and risk scoring."""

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
from app.ai.classifier import build_feature_text, predict_sample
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
    """Read configurable detection thresholds from settings or return defaults."""
    target_db = db if db is not None else get_db()
    defaults: dict[str, Any] = {
        "streak_threshold_seconds": 120,
        "gap_tolerance_seconds": 30,
        "cooldown_minutes": 10,
        "off_hours_start": 18,
        "off_hours_end": 8,
        "practical_mode_labs": [],
        "burst_unique_apps_threshold": 8,
        "ai_confidence_threshold": 0.65,
    }
    doc = target_db["settings"].find_one({"key": "detection_config"})
    if doc and isinstance(doc.get("value"), dict):
        defaults.update(doc["value"])
    return defaults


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
        dom_rule = db["restricted_domains"].find_one({"domain": candidate})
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

    dur_bonus = min(20, int((max(accumulated_seconds, 0) / 120.0) * 10))
    if dur_bonus > 0:
        score += dur_bonus
        factors.append(f"Continuous duration {accumulated_seconds}s (+{dur_bonus})")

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
    """Evaluate a single sample: whitelists -> rules -> AI classifier (never AI before rules)."""
    if _is_whitelisted(sample, db):
        return {"restricted": False, "source": "whitelist"}

    rule_hit = _match_deterministic_rule(sample, db)
    if rule_hit is not None:
        category, matched_rule = rule_hit
        return {
            "restricted": True,
            "category": category,
            "matched_rule": matched_rule,
            "source": "rule",
        }

    # Rules did not decide this sample; fall back to AI classifier.
    text = build_feature_text(
        sample.get("app_name"),
        sample.get("window_title"),
        sample.get("domain"),
    )
    threshold = float(cfg.get("ai_confidence_threshold", 0.65))
    pred = predict_sample(text, confidence_threshold=threshold)
    if not pred.get("model_available"):
        return {"restricted": False, "source": "none"}

    if pred.get("needs_review"):
        db["ai_review_queue"].insert_one(
            {
                "device_id": sample.get("device_id"),
                "lab_code": sample.get("lab_code", ""),
                "text": text,
                "predicted_label": pred["label"],
                "confidence": pred["confidence"],
                "status": "needs_review",
                "created_at": datetime.now(timezone.utc),
            }
        )
        return {"restricted": False, "source": "needs_review"}

    if pred["label"] != "safe":
        return {
            "restricted": True,
            "category": pred["label"],
            "matched_rule": f"ai:{pred['label']} ({pred['confidence']:.2f})",
            "source": "ai",
        }

    return {"restricted": False, "source": "ai_safe"}


def process_activity_batch(samples: list[dict[str, Any]], db: Database | None = None) -> list[dict[str, Any]]:
    """Process a batch of activity samples in chronological order, enforcing the 2-minute rule."""
    if not samples:
        return []

    target_db = db if db is not None else get_db()
    cfg = get_detection_settings(target_db)
    streak_threshold = int(cfg.get("streak_threshold_seconds", 120))
    gap_tolerance = int(cfg.get("gap_tolerance_seconds", 30))
    cooldown_minutes = int(cfg.get("cooldown_minutes", 10))
    practical_labs = set(cfg.get("practical_mode_labs") or [])

    ordered = sorted(samples, key=lambda s: s["timestamp"])
    created_incidents: list[dict[str, Any]] = []

    # Check IsolationForest anomaly once for the device if >= 20 samples exist.
    device_id = ordered[0]["device_id"]
    recent_docs = list(
        target_db["activity"].find({"device_id": device_id}).sort("timestamp", ASCENDING).limit(50)
    )
    anom_result = evaluate_device_anomaly(
        recent_docs,
        is_restricted_fn=lambda s: _match_deterministic_rule(s, target_db) is not None,
        off_hours_fn=lambda dt: _is_off_hours(dt, cfg),
    )
    anomaly_flagged = bool(anom_result.get("anomaly", False))

    for sample in ordered:
        ts = sample["timestamp"]
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        dur = int(sample.get("interval_seconds", 10))
        decision = evaluate_sample(sample, db=target_db, cfg=cfg)

        if not decision.get("restricted"):
            # Any non-restricted sample breaks the active restricted streak.
            target_db["device_streaks"].delete_many({"device_id": device_id})
            continue

        category = decision["category"]
        streak = target_db["device_streaks"].find_one({"device_id": device_id, "category": category})
        if streak is not None:
            last_ts = streak["last_sample_time"]
            if last_ts.tzinfo is None:
                last_ts = last_ts.replace(tzinfo=timezone.utc)
            gap = (ts - last_ts).total_seconds()
            if 0 <= gap <= gap_tolerance:
                accumulated = int(streak["accumulated_seconds"]) + dur
                streak_start = streak["streak_start"]
            elif gap < 0:
                # Out-of-order late sample already covered or earlier than streak head.
                continue
            else:
                accumulated = dur
                streak_start = ts
        else:
            # Clear streaks for other categories when switching restricted categories.
            target_db["device_streaks"].delete_many({"device_id": device_id, "category": {"$ne": category}})
            accumulated = dur
            streak_start = ts

        target_db["device_streaks"].update_one(
            {"device_id": device_id, "category": category},
            {
                "$set": {
                    "device_id": device_id,
                    "category": category,
                    "streak_start": streak_start,
                    "accumulated_seconds": accumulated,
                    "last_sample_time": ts,
                }
            },
            upsert=True,
        )

        if accumulated < streak_threshold:
            continue

        # Check deduplication & cooldown: attach to open/cooldown incident if present.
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
                {"$inc": {"sample_count": 1}, "$set": {"last_activity_at": ts, "updated_at": now}},
            )
            continue

        prior_24h = target_db["incidents"].count_documents(
            {"device_id": device_id, "created_at": {"$gte": ts - timedelta(hours=24)}}
        )
        lab_code = sample.get("lab_code", "")
        risk_score, risk_factors = compute_risk_score(
            category=category,
            accumulated_seconds=accumulated,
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
            started_at=streak_start,
            db=target_db,
        )
        inc_doc = {
            "device_id": device_id,
            "lab_code": lab_code,
            "branch": sample.get("branch", ""),
            "section": sample.get("section", ""),
            "category": category,
            "severity": severity,
            "trigger_detail": f"{sample.get('app_name')} | {sample.get('domain') or sample.get('window_title')}",
            "matched_rule": decision["matched_rule"],
            "source": decision["source"],
            "started_at": streak_start,
            "last_activity_at": ts,
            "cooldown_until": ts + timedelta(minutes=cooldown_minutes),
            "status": "open",
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "sample_count": 1,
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
        created_incidents.append(inc_doc)
        emit_incident_notification(inc_doc)
        queue_incident_notification(inc_doc, db=target_db)

    return created_incidents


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
