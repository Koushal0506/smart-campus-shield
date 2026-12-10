"""Dashboard aggregation service backed by real MongoDB queries."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from pymongo import ASCENDING, DESCENDING
from pymongo.database import Database

from app.models.db import get_db
from app.services.device_service import compute_online_status
from app.services.incident_service import list_incidents_filtered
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
