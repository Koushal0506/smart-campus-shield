"""Dashboard aggregation service backed by real MongoDB queries."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from app.models.db import get_db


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
