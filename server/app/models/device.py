"""MongoDB data access helpers for registered lab devices and device events."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
from typing import Any

from app.models.db import get_db


def hash_api_key(raw_api_key: str) -> str:
    """Return the SHA-256 hex digest of a device API key for storage/comparison."""
    return hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()


def verify_api_key_hash(raw_api_key: str, stored_hash: str) -> bool:
    """Verify a raw API key against stored SHA-256 hash in constant time."""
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
    status: str = "active",
) -> dict[str, Any]:
    """Insert a device record storing only the hashed API key."""
    now = datetime.now(timezone.utc)
    doc = {
        "device_id": device_id,
        "api_key_hash": hash_api_key(raw_api_key),
        "lab_code": lab_code,
        "status": status,
        "is_deleted": False,
        "tamper_suspected": False,
        "created_at": now,
        "updated_at": now,
    }
    res = get_db()["devices"].insert_one(doc)
    doc["_id"] = res.inserted_id
    return doc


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
                "hostname": hostname,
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
