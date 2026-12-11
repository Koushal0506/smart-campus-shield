"""Dashboard aggregation service backed by real MongoDB queries."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any
from pymongo import ASCENDING, DESCENDING
from pymongo.database import Database

from app.ai.orchestrator import get_ai_orchestrator
from app.models.db import get_db
from app.services.device_service import compute_online_status
from app.services.incident_service import _scope_query_for_user, list_incidents_filtered
from app.services.timetable_service import DAY_NAMES, get_active_entry, get_college_timezone


def get_admin_summary() -> dict[str, int]:
    """Return real device, incident, and user counts from MongoDB."""
    db = get_db()
    now = datetime.now(timezone.utc)
    online_cutoff = now - timedelta(seconds=30)

    total_computers = db["devices"].count_documents({"is_deleted": {"$ne": True}})
    online_computers = db["devices"].count_documents(
        {
            "is_deleted": {"$ne": True},
            "status": "active",
            "last_seen_at": {"$gte": online_cutoff},
        }
    )
    offline_computers = max(total_computers - online_computers, 0)
    active_incidents = db["incidents"].count_documents(
        {
            "status": {
                "$in": [
                    "open",
                    "acknowledged",
                    "escalated",
                    "admin_intervention_requested",
                ]
            }
        }
    )
    users_count = db["users"].count_documents({})

    return {
        "total_computers": int(total_computers),
        "online_computers": int(online_computers),
        "offline_computers": int(offline_computers),
        "active_incidents": int(active_incidents),
        "users_count": int(users_count),
    }


def get_ai_agent_telemetry(db: Database | None = None) -> dict[str, Any]:
    """Return real MongoDB counts for AI pipeline, severity breakdown, and email delivery."""
    target_db = db if db is not None else get_db()
    orch = get_ai_orchestrator()
    routing = orch.get_routing_stats()
    avail = orch.get_provider_availability()

    pending_ai_tasks = target_db["ai_review_queue"].count_documents({"status": "needs_review"})
    processed_events = target_db["activity"].count_documents({})
    restricted_detected = target_db["incidents"].count_documents({})

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for row in target_db["incidents"].aggregate([{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]):
        k = str(row.get("_id") or "").lower()
        if k in sev_counts:
            sev_counts[k] = int(row["count"])

    emails_sent = target_db["email_logs"].count_documents({"status": "sent"})
    emails_failed = target_db["email_logs"].count_documents({"status": "failed"})
    emails_pending = target_db["email_logs"].count_documents({"status": {"$in": ["pending", "sending"]}})
    pending_faculty_mapping = target_db["email_logs"].count_documents({"status": "pending_faculty_mapping"})

    last_inc = target_db["incidents"].find_one({}, {"created_at": 1}, sort=[("created_at", DESCENDING)])
    last_exec = last_inc.get("created_at") if last_inc else None

    recent_blocked_websites = list(
        target_db["incidents"]
        .find(
            {
                "domain": {"$nin": [None, ""]},
                "$or": [{"block_status": "auto_blocked"}, {"auto_response_status": "queued"}],
            },
            {
                "domain": 1,
                "category": 1,
                "ml_confidence": 1,
                "risk_score": 1,
                "device_id": 1,
                "branch": 1,
                "section": 1,
                "block_status": 1,
                "auto_response_status": 1,
                "source": 1,
                "created_at": 1,
            },
        )
        .sort("created_at", DESCENDING)
        .limit(10)
    )

    return {
        "operational": bool(avail.get("local_ml", {}).get("available")),
        "last_execution": last_exec,
        "pending_ai_tasks": int(pending_ai_tasks),
        "processed_events": int(processed_events),
        "restricted_detected": int(restricted_detected),
        "severity_counts": sev_counts,
        "emails_sent": int(emails_sent),
        "emails_failed": int(emails_failed),
        "emails_pending": int(emails_pending),
        "pending_faculty_mapping": int(pending_faculty_mapping),
        "provider_usage": routing.get("provider_usage_counts", {}),
        "recent_blocked_websites": recent_blocked_websites,
    }


def get_admin_charts() -> dict[str, dict[str, list[Any]]]:
    """Return 7-day incident counts and device counts grouped by lab."""
    db = get_db()
    today = datetime.now(timezone.utc).date()
    day_dates = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
    day_labels = [d.isoformat() for d in day_dates]
    day_counts_map = {label: 0 for label in day_labels}

    start_dt = datetime.combine(day_dates[0], datetime.min.time(), tzinfo=timezone.utc)
    incident_pipeline = [
        {"$match": {"created_at": {"$gte": start_dt}}},
        {
            "$group": {
                "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}},
                "count": {"$sum": 1},
            }
        },
    ]
    for row in db["incidents"].aggregate(incident_pipeline):
        day_key = row.get("_id")
        if day_key in day_counts_map:
            day_counts_map[day_key] = int(row["count"])

    lab_pipeline = [
        {"$match": {"is_deleted": {"$ne": True}}},
        {"$group": {"_id": "$lab_code", "count": {"$sum": 1}}},
        {"$sort": {"_id": 1}},
    ]
    lab_labels: list[str] = []
    lab_counts: list[int] = []
    for row in db["devices"].aggregate(lab_pipeline):
        lab_labels.append(str(row.get("_id") or "Unassigned"))
        lab_counts.append(int(row["count"]))

    return {
        "incidents_last_7_days": {
            "labels": day_labels,
            "counts": [day_counts_map[label] for label in day_labels],
        },
        "devices_by_lab": {
            "labels": lab_labels,
            "counts": lab_counts,
        },
    }


def get_faculty_dashboard_data(user: dict[str, Any], db: Database | None = None) -> dict[str, Any]:
    """Assemble real-time faculty classes, lab computers, assigned incidents, and scoped activity."""
    target_db = db if db is not None else get_db()
    now = datetime.now(timezone.utc)
    local_dt = now.astimezone(get_college_timezone())
    local_date = local_dt.strftime("%Y-%m-%d")
    dow = local_dt.weekday()
    local_hhmm = local_dt.strftime("%H:%M")

    fac_doc = target_db["faculty"].find_one({"user_id": user.get("_id"), "is_active": True})
    current_classes: list[dict[str, Any]] = []
    upcoming_classes: list[dict[str, Any]] = []
    active_lab_codes: set[str] = set(user.get("assigned_labs") or [])

    if fac_doc is not None:
        approved_tts = {
            t["_id"]: t
            for t in target_db["timetables"].find(
                {
                    "status": "approved",
                    "effective_from": {"$lte": local_date},
                    "effective_to": {"$gte": local_date},
                }
            )
        }
        entries = list(
            target_db["timetable_entries"]
            .find({"timetable_id": {"$in": list(approved_tts.keys())}, "faculty_id": fac_doc["_id"]})
            .sort([("day_of_week", ASCENDING), ("start_time", ASCENDING)])
        )
        for e in entries:
            tt = approved_tts[e["timetable_id"]]
            lab_code = e.get("lab_code")
            if e["day_of_week"] == dow:
                active = get_active_entry(tt["branch"], tt["section"], lab_code, now, db=target_db)
                if active.get("status") in {"scheduled", "substituted"} and active.get("entry", {}).get("_id") == e["_id"]:
                    current_classes.append({**e, "branch": tt["branch"], "section": tt["section"], "status": active["status"]})
                    if lab_code:
                        active_lab_codes.add(lab_code)
                    continue
                if e["start_time"] > local_hhmm:
                    upcoming_classes.append({**e, "branch": tt["branch"], "section": tt["section"], "day_name": DAY_NAMES[e["day_of_week"]]})
            elif e["day_of_week"] > dow:
                upcoming_classes.append({**e, "branch": tt["branch"], "section": tt["section"], "day_name": DAY_NAMES[e["day_of_week"]]})

    # Relevant lab computers.
    devices: list[dict[str, Any]] = []
    if active_lab_codes:
        devices = list(
            target_db["devices"]
            .find(
                {"lab_code": {"$in": list(active_lab_codes)}, "is_deleted": {"$ne": True}},
                {"api_key_hash": 0},
            )
            .sort("hostname", ASCENDING)
        )
        for d in devices:
            d["online_status"] = compute_online_status(d, now=now)

    # Assigned incidents.
    incidents = list_incidents_filtered(user, page=1, per_page=15, db=target_db)["items"]

    # Scoped activity history for relevant devices.
    device_ids = [d["device_id"] for d in devices]
    scoped_activity: list[dict[str, Any]] = []
    if device_ids:
        scoped_activity = list(
            target_db["activity"]
            .find({"device_id": {"$in": device_ids}}, {"_id": 0, "idempotency_key": 0})
            .sort("timestamp", DESCENDING)
            .limit(20)
        )

    return {
        "current_classes": current_classes,
        "upcoming_classes": upcoming_classes[:10],
        "devices": devices,
        "incidents": incidents,
        "scoped_activity": scoped_activity,
    }


def get_lab_admin_dashboard_data(user: dict[str, Any], db: Database | None = None) -> dict[str, Any]:
    """Assemble real lab computers, scoped incidents, and recent activity for Lab Administrators."""
    target_db = db if db is not None else get_db()
    now = datetime.now(timezone.utc)
    assigned_labs = user.get("assigned_labs") or []

    dev_q: dict[str, Any] = {"is_deleted": {"$ne": True}}
    if assigned_labs:
        dev_q["lab_code"] = {"$in": assigned_labs}

    devices = list(target_db["devices"].find(dev_q, {"api_key_hash": 0}).sort("hostname", ASCENDING))
    for d in devices:
        d["online_status"] = compute_online_status(d, now=now)

    incidents = list_incidents_filtered(user, page=1, per_page=15, db=target_db)["items"]

    device_ids = [d["device_id"] for d in devices]
    recent_activity: list[dict[str, Any]] = []
    if device_ids:
        recent_activity = list(
            target_db["activity"]
            .find({"device_id": {"$in": device_ids}}, {"_id": 0, "idempotency_key": 0})
            .sort("timestamp", DESCENDING)
            .limit(20)
        )

    return {
        "devices": devices,
        "incidents": incidents,
        "recent_activity": recent_activity,
        "assigned_labs": assigned_labs,
    }


def get_live_feed_data(user: dict[str, Any], db: Database | None = None) -> dict[str, Any]:
    """Return live summary counts and latest scoped incidents for polling/SocketIO sync."""
    target_db = db if db is not None else get_db()
    summary = get_admin_summary() if user.get("role") in {"super_admin", "college_admin"} else {}
    incidents_raw = list_incidents_filtered(user, page=1, per_page=10, db=target_db)["items"]
    incidents_out = []
    for inc in incidents_raw:
        created = inc.get("created_at")
        incidents_out.append(
            {
                "incident_id": str(inc["_id"]),
                "device_id": inc.get("device_id"),
                "lab_code": inc.get("lab_code", ""),
                "category": inc.get("category"),
                "severity": inc.get("severity"),
                "risk_score": inc.get("risk_score"),
                "status": inc.get("status"),
                "assigned_to_name": inc.get("assigned_to_name") or inc.get("assignment_source"),
                "created_at": created.strftime("%Y-%m-%d %H:%M:%S UTC") if isinstance(created, datetime) else "-",
            }
        )
    return {"summary": summary, "incidents": incidents_out}


def _load_classifier_status() -> dict[str, Any]:
    """Read real local ML classifier metadata without fabricating accuracy."""
    meta_path = Path(__file__).resolve().parent.parent.parent / "ml_models" / "classifier_meta.json"
    if not meta_path.exists():
        return {"trained": False, "version": "not_trained", "trained_at": None, "sample_count": 0}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        return {
            "trained": True,
            "version": str(data.get("version") or "unknown"),
            "trained_at": data.get("trained_at"),
            "sample_count": int(data.get("sample_count") or 0),
        }
    except (OSError, ValueError, TypeError):
        return {"trained": False, "version": "error_reading_meta", "trained_at": None, "sample_count": 0}


def get_ai_insights(
    user: dict[str, Any],
    *,
    db: Database | None = None,
    orchestrator: Any | None = None,
) -> dict[str, Any]:
    """Build role-scoped AI insights from real MongoDB records and orchestrator status."""
    role = str((user or {}).get("role") or "")
    if role not in {"super_admin", "college_admin", "faculty"}:
        raise PermissionError("AI Insights are available to administrators and faculty only.")

    target_db = db if db is not None else get_db()
    orch = orchestrator if orchestrator is not None else get_ai_orchestrator()
    is_admin = role in {"super_admin", "college_admin"}

    scope_q = _scope_query_for_user(user, target_db)
    match_q = scope_q if scope_q else {}

    # 1. Activity classification statistics (by detection source & average ML confidence)
    source_rows = list(
        target_db["incidents"].aggregate(
            [
                {"$match": match_q},
                {
                    "$group": {
                        "_id": {"$ifNull": ["$source", "rule"]},
                        "count": {"$sum": 1},
                        "avg_conf": {"$avg": {"$ifNull": ["$ml_confidence", 0.0]}},
                    }
                },
                {"$sort": {"count": -1}},
            ]
        )
    )
    classification_stats = [
        {
            "source": str(r["_id"]),
            "count": int(r["count"]),
            "avg_confidence": round(float(r.get("avg_conf") or 0.0), 2),
        }
        for r in source_rows
    ]

    # 2. Anomaly detection statistics
    anomaly_q = (
        {"$and": [match_q, {"$or": [{"anomaly_score": {"$gt": 0}}, {"source": "anomaly"}]}]}
        if match_q
        else {"$or": [{"anomaly_score": {"$gt": 0}}, {"source": "anomaly"}]}
    )
    anomaly_count = target_db["incidents"].count_documents(anomaly_q)
    anomaly_agg = list(
        target_db["incidents"].aggregate(
            [
                {"$match": anomaly_q},
                {"$group": {"_id": None, "max_score": {"$max": "$anomaly_score"}, "avg_score": {"$avg": "$anomaly_score"}}},
            ]
        )
    )
    anomaly_stats = {
        "flagged_count": int(anomaly_count),
        "max_score": round(float(anomaly_agg[0].get("max_score") or 0.0), 3) if anomaly_agg else 0.0,
        "avg_score": round(float(anomaly_agg[0].get("avg_score") or 0.0), 3) if anomaly_agg else 0.0,
    }

    # 3. Risk distribution
    risk_dist = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for inc in target_db["incidents"].find(match_q, {"risk_score": 1}):
        score = int(inc.get("risk_score") or 0)
        if score >= 90:
            risk_dist["critical"] += 1
        elif score >= 70:
            risk_dist["high"] += 1
        elif score >= 40:
            risk_dist["medium"] += 1
        else:
            risk_dist["low"] += 1

    # 4. Recent AI explanations & recommendations (scoped)
    recent_ai = []
    for inc in (
        target_db["incidents"]
        .find(
            match_q,
            {
                "_id": 1,
                "device_id": 1,
                "category": 1,
                "risk_score": 1,
                "ai_explanation": 1,
                "ai_next_steps": 1,
                "ai_explanation_provider": 1,
                "ai_explanation_status": 1,
            },
        )
        .sort("created_at", DESCENDING)
        .limit(5)
    ):
        recent_ai.append(
            {
                "incident_id": str(inc["_id"]),
                "device_id": str(inc.get("device_id") or ""),
                "category": str(inc.get("category") or ""),
                "risk_score": int(inc.get("risk_score") or 0),
                "explanation": str(inc.get("ai_explanation") or ""),
                "recommendations": str(inc.get("ai_next_steps") or ""),
                "provider": str(inc.get("ai_explanation_provider") or "none"),
                "status": str(inc.get("ai_explanation_status") or "not_requested"),
            }
        )

    # 5. Model status, Gemini & Groq availability
    avail = orch.get_provider_availability()
    model_status = _load_classifier_status()

    # 6. Admin-only AI report history and AI processing errors
    report_history: list[dict[str, Any]] = []
    processing_errors: list[dict[str, Any]] = []
    if is_admin:
        for log in (
            target_db["audit_logs"]
            .find({"action": {"$in": ["report_exported_csv", "report_exported_pdf", "admin_assistant_query"]}})
            .sort("created_at", DESCENDING)
            .limit(5)
        ):
            ts = log.get("created_at")
            report_history.append(
                {
                    "action": str(log.get("action") or ""),
                    "target": str(log.get("target") or ""),
                    "created_at": ts.strftime("%Y-%m-%d %H:%M UTC") if isinstance(ts, datetime) else "-",
                }
            )
        for err_inc in (
            target_db["incidents"]
            .find({"ai_explanation_status": "failed"}, {"_id": 1, "device_id": 1, "category": 1, "updated_at": 1})
            .sort("updated_at", DESCENDING)
            .limit(5)
        ):
            ts = err_inc.get("updated_at")
            processing_errors.append(
                {
                    "incident_id": str(err_inc["_id"]),
                    "device_id": str(err_inc.get("device_id") or ""),
                    "category": str(err_inc.get("category") or ""),
                    "updated_at": ts.strftime("%Y-%m-%d %H:%M UTC") if isinstance(ts, datetime) else "-",
                }
            )

    return {
        "is_admin": is_admin,
        "classification_stats": classification_stats,
        "anomaly_stats": anomaly_stats,
        "risk_distribution": risk_dist,
        "recent_explanations": recent_ai,
        "model_status": model_status,
        "providers": {
            "gemini": avail.get("gemini", {"available": False, "configured": False, "enabled": False}),
            "groq": avail.get("groq", {"available": False, "configured": False, "enabled": False}),
        },
        "report_history": report_history,
        "processing_errors": processing_errors,
    }
