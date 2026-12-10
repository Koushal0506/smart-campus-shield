"""Activity normalization, privacy guard, idempotent bulk storage, and read queries."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any
from pymongo import DESCENDING
from pymongo.errors import BulkWriteError

from app.models.db import get_db
from app.security.validators import ValidationError, require_string

# Strict whitelist of fields accepted from an agent activity sample.
ALLOWED_SAMPLE_FIELDS: frozenset[str] = frozenset(
    {"timestamp", "app_name", "window_title", "domain", "url", "interval_seconds"}
)

# Strict whitelist of fields permitted in persisted activity documents.
ALLOWED_STORED_ACTIVITY_FIELDS: frozenset[str] = frozenset(
    {
        "device_id",
        "lab_code",
        "branch",
        "section",
        "timestamp",
        "app_name",
        "window_title",
        "domain",
        "registrable_domain",
        "url",
        "interval_seconds",
        "received_at",
        "idempotency_key",
    }
)

_SECOND_LEVEL_SUFFIXES: frozenset[str] = frozenset(
    {"co.uk", "org.uk", "ac.uk", "co.in", "org.in", "ac.in", "edu.in", "com.au", "co.jp"}
)


def extract_registrable_domain(domain: str | None) -> str | None:
    """Extract a normalized registrable domain (e.g., docs.python.org -> python.org)."""
    if not domain:
        return None
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or "." not in cleaned:
        return cleaned or None
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = ".".join(parts[-2:])
    if last_two in _SECOND_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def compute_idempotency_key(device_id: str, timestamp: datetime, app_name: str) -> str:
    """Build a deterministic key (device_id + timestamp + app_name) to deduplicate replays."""
    raw = f"{device_id}|{timestamp.astimezone(timezone.utc).isoformat()}|{app_name}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def assert_no_unknown_sample_fields(sample: dict[str, Any]) -> None:
    """Privacy guard: reject any sample containing unexpected or extra telemetry fields."""
    extra = set(sample.keys()) - ALLOWED_SAMPLE_FIELDS
    if extra:
        raise ValidationError(f"Unsupported activity sample field(s): {', '.join(sorted(extra))}.")


def sanitize_activity_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Strip any non-whitelisted keys before database insertion."""
    return {k: v for k, v in doc.items() if k in ALLOWED_STORED_ACTIVITY_FIELDS}


def bulk_store_activity(samples: list[dict[str, Any]]) -> tuple[int, float | None]:
    """Bulk-insert activity samples with ordered=False, ignoring idempotent duplicates.

    Returns (inserted_count, latest_queue_lag_seconds).
    """
    if not samples:
        return 0, None

    now = datetime.now(timezone.utc)
    docs: list[dict[str, Any]] = []
    lags: list[float] = []
    for s in samples:
        ts = s["timestamp"]
        lag = max(0.0, (now - ts).total_seconds())
        lags.append(lag)
        doc = sanitize_activity_document({**s, "received_at": now})
        docs.append(doc)

    latest_lag = round(lags[-1], 2) if lags else None
    col = get_db()["activity"]
    try:
        res = col.insert_many(docs, ordered=False)
        return len(res.inserted_ids), latest_lag
    except BulkWriteError as exc:
        write_errors = exc.details.get("writeErrors", [])
        # Duplicate key errors (code 11000) come from idempotent offline-queue replays.
        non_dup = [err for err in write_errors if err.get("code") != 11000]
        if non_dup:
            raise
        inserted = int(exc.details.get("nInserted", 0))
        return inserted, latest_lag


def query_device_activity(
    device_id: str,
    *,
    start_dt: datetime | None = None,
    end_dt: datetime | None = None,
    page: int = 1,
    per_page: int = 20,
) -> dict[str, Any]:
    """Return paginated activity samples for device_id using the (device_id, timestamp) index."""
    query: dict[str, Any] = {"device_id": device_id}
    if start_dt is not None or end_dt is not None:
        ts_filter: dict[str, Any] = {}
        if start_dt is not None:
            ts_filter["$gte"] = start_dt
        if end_dt is not None:
            ts_filter["$lte"] = end_dt
        query["timestamp"] = ts_filter

    col = get_db()["activity"]
    total = col.count_documents(query)
    page = max(1, page)
    per_page = min(max(1, per_page), 100)
    skip = (page - 1) * per_page

    rows = list(
        col.find(query, {"_id": 0, "idempotency_key": 0})
        .sort("timestamp", DESCENDING)
        .skip(skip)
        .limit(per_page)
    )
    for row in rows:
        if isinstance(row.get("timestamp"), datetime):
            row["timestamp"] = row["timestamp"].strftime("%Y-%m-%dT%H:%M:%SZ")
        if isinstance(row.get("received_at"), datetime):
            row["received_at"] = row["received_at"].strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "items": rows,
        "total": int(total),
        "page": page,
        "total_pages": max(1, (total + per_page - 1) // per_page),
    }


def get_top_apps_and_domains(device_id: str, limit: int = 10) -> dict[str, list[dict[str, Any]]]:
    """Aggregate top apps and registrable domains by total interval_seconds for a device."""
    col = get_db()["activity"]
    apps_pipeline = [
        {"$match": {"device_id": device_id}},
        {"$group": {"_id": "$app_name", "seconds": {"$sum": "$interval_seconds"}, "samples": {"$sum": 1}}},
        {"$sort": {"seconds": -1}},
        {"$limit": limit},
    ]
    domains_pipeline = [
        {"$match": {"device_id": device_id, "domain": {"$ne": None}}},
        {"$group": {"_id": "$registrable_domain", "seconds": {"$sum": "$interval_seconds"}, "samples": {"$sum": 1}}},
        {"$sort": {"seconds": -1}},
        {"$limit": limit},
    ]
    top_apps = [
        {"app_name": r["_id"], "seconds": int(r["seconds"]), "samples": int(r["samples"])}
        for r in col.aggregate(apps_pipeline)
    ]
    top_domains = [
        {"domain": r["_id"] or "unknown", "seconds": int(r["seconds"]), "samples": int(r["samples"])}
        for r in col.aggregate(domains_pipeline)
    ]
    return {"top_apps": top_apps, "top_domains": top_domains}


def parse_optional_iso_date(value: str | None, *, end_of_day: bool = False) -> datetime | None:
    """Parse an optional YYYY-MM-DD or ISO 8601 date filter string."""
    if not value or not value.strip():
        return None
    raw = require_string(value, "date", min_len=8, max_len=32)
    try:
        if len(raw) == 10:
            dt = datetime.fromisoformat(raw + ("T23:59:59+00:00" if end_of_day else "T00:00:00+00:00"))
        else:
            norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            dt = datetime.fromisoformat(norm)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError as exc:
        raise ValidationError("Invalid date filter format. Use YYYY-MM-DD.") from exc
