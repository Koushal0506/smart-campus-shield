"""MongoDB data access helpers for registered lab devices and device events."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import os
from typing import Any
from pymongo import ASCENDING, ReturnDocument

from app.models.db import get_db


def _get_pepper() -> str:
    """Return optional server-side HMAC pepper for high-entropy device API keys."""
    return os.environ.get("API_KEY_PEPPER", "")


def hash_api_key(raw_api_key: str) -> str:
    """Hash a device API key using HMAC-SHA256 (with pepper if configured) or SHA-256."""
    pepper = _get_pepper()
    if pepper:
        return hmac.new(
            pepper.encode("utf-8"),
            raw_api_key.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    return hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()


def verify_api_key_hash(raw_api_key: str, stored_hash: str) -> bool:
    """Verify a raw API key against stored hash in constant time."""
    if not raw_api_key or not stored_hash:
        return False
    candidate = hash_api_key(raw_api_key)
    return hmac.compare_digest(candidate, stored_hash)


def find_device_by_id(device_id: str) -> dict[str, Any] | None:
    """Look up a device document by its permanent unique device_id."""
    return get_db()["devices"].find_one({"device_id": device_id})


def create_device_record(
    *,
    device_id: str,
    raw_api_key: str,
    lab_code: str,
    hostname: str = "",
    branch: str = "",
    section: str = "",
    notes: str = "",
    status: str = "active",
) -> dict[str, Any]:
    """Insert a device record storing only the hashed API key."""
    now = datetime.now(timezone.utc)
    doc = {
        "device_id": device_id,
        "api_key_hash": hash_api_key(raw_api_key),
        "hostname": hostname,
        "hostname_reported": None,
        "lab_code": lab_code,
        "branch": branch,
        "section": section,
        "notes": notes,
        "status": status,
        "is_deleted": False,
        "tamper_suspected": False,
        "ip_address": None,
        "agent_version": None,
        "last_seen_at": None,
        "health": {"cpu_percent": None, "memory_percent": None, "disk_percent": None},
        "created_at": now,
        "updated_at": now,
    }
    res = get_db()["devices"].insert_one(doc)
    doc["_id"] = res.inserted_id
    return doc


def update_device_fields(device_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
    """Update fields on a non-deleted device document."""
    updates_ts = {**updates, "updated_at": datetime.now(timezone.utc)}
    return get_db()["devices"].find_one_and_update(
        {"device_id": device_id, "is_deleted": {"$ne": True}},
        {"$set": updates_ts},
        return_document=ReturnDocument.AFTER,
    )


def query_devices(
    query: dict[str, Any],
    *,
    skip: int = 0,
    limit: int = 20,
) -> tuple[list[dict[str, Any]], int]:
    """Return paginated device documents (excluding api_key_hash) and total count."""
    col = get_db()["devices"]
    total = col.count_documents(query)
    cursor = (
        col.find(query, {"api_key_hash": 0})
        .sort("created_at", ASCENDING)
        .skip(skip)
        .limit(limit)
    )
    return list(cursor), int(total)


def update_device_heartbeat(
    device_id: str,
    *,
    hostname: str,
    ip_address: str,
    username: str,
    agent_version: str,
) -> None:
    """Update live device telemetry fields upon a valid heartbeat."""
    now = datetime.now(timezone.utc)
    get_db()["devices"].update_one(
        {"device_id": device_id},
        {
            "$set": {
                "hostname_reported": hostname,
                "ip_address": ip_address,
                "username": username,
                "agent_version": agent_version,
                "last_seen_at": now,
                "updated_at": now,
            }
        },
    )


def flag_device_tamper(device_id: str, timestamp: datetime) -> None:
    """Mark a device as tamper_suspected after receiving a tamper_suspected event."""
    get_db()["devices"].update_one(
        {"device_id": device_id},
        {
            "$set": {
                "tamper_suspected": True,
                "tamper_last_at": timestamp,
                "updated_at": datetime.now(timezone.utc),
            }
        },
    )
