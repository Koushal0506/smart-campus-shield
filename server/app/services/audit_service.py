"""Immutable security audit logging service."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from bson import ObjectId
from flask import current_app
from pymongo.errors import PyMongoError

from app.models.db import get_db

_SENSITIVE_DETAIL_KEYS = {"password", "password_hash", "token", "api_key", "secret"}


def _sanitize_details(details: dict[str, Any] | str | None) -> dict[str, Any] | str | None:
    """Strip any sensitive keys from structured audit details before persistence."""
    if details is None or isinstance(details, str):
        return details
    cleaned: dict[str, Any] = {}
    for key, value in details.items():
        if str(key).lower() in _SENSITIVE_DETAIL_KEYS:
            cleaned[key] = "[REDACTED]"
        else:
            cleaned[key] = value
    return cleaned


def log_event(
    actor_id: str | ObjectId | None,
    action: str,
    target: str | None,
    ip: str | None,
    outcome: str,
    details: dict[str, Any] | str | None = None,
) -> None:
    """Record a security or administrative event in audit_logs."""
    actor_obj: ObjectId | None = None
    if isinstance(actor_id, ObjectId):
        actor_obj = actor_id
    elif isinstance(actor_id, str) and ObjectId.is_valid(actor_id):
        actor_obj = ObjectId(actor_id)

    doc = {
        "actor_id": actor_obj,
        "action": str(action),
        "target_id": str(target) if target is not None else None,
        "ip_address": str(ip) if ip is not None else None,
        "outcome": str(outcome),
        "detail": _sanitize_details(details),
        "created_at": datetime.now(timezone.utc),
    }

    try:
        get_db()["audit_logs"].insert_one(doc)
    except (PyMongoError, RuntimeError) as exc:
        # Never crash the request on audit write failure, but log loudly to server logs.
        current_app.logger.error("Failed to write audit log (%s): %s", action, exc.__class__.__name__)
