"""Business logic for Agent API v2 endpoints (heartbeat, activity, events, commands)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from flask import current_app
from pymongo import ASCENDING

from app.models.db import get_db
from app.models.device import flag_device_tamper, record_device_event_state, update_device_heartbeat, update_device_queue_lag
from app.security.validators import ValidationError, require_string, validate_choice
from app.services.activity_service import (
    assert_no_unknown_sample_fields,
    bulk_store_activity,
    compute_idempotency_key,
    extract_registrable_domain,
)

_ALLOWED_EVENT_TYPES = ("agent_started", "agent_stopping", "tamper_suspected", "lock_overridden")
_ALLOWED_RESULT_STATUSES = ("done", "failed")
_DEFAULT_NOTICE_TEXT = (
    "This college-owned lab computer is monitored for academic integrity and cybersecurity."
)


def parse_utc_timestamp(value: Any, field_name: str = "timestamp") -> datetime:
    """Parse an ISO 8601 UTC timestamp and enforce retention/future bounds."""
    raw = require_string(value, field_name, min_len=10, max_len=64)
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValidationError(f"Field '{field_name}' must be a valid ISO 8601 UTC timestamp.") from exc

    if dt.tzinfo is None:
        raise ValidationError(f"Field '{field_name}' must include UTC timezone offset or 'Z'.")
    dt_utc = dt.astimezone(timezone.utc)

    now = datetime.now(timezone.utc)
    if dt_utc > now + timedelta(minutes=5):
        raise ValidationError(f"Field '{field_name}' cannot be in the far future.")

    retention_days = int(current_app.config.get("ACTIVITY_RETENTION_DAYS", 30))
    if dt_utc < now - timedelta(days=retention_days):
        raise ValidationError(f"Field '{field_name}' is older than the {retention_days}-day retention limit.")

    return dt_utc


def strip_url_query(url_value: Any) -> str | None:
    """Strip query string and fragment from a URL as server-side defense in depth."""
    if url_value is None:
        return None
    raw = require_string(url_value, "url", min_len=1, max_len=2048)
    parts = urlsplit(raw)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValidationError("Field 'url' must be a valid http or https URL.")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def validate_heartbeat_payload(payload: Any) -> dict[str, str]:
    """Validate POST /api/agent/heartbeat JSON payload."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a JSON object.")
    hostname = require_string(payload.get("hostname"), "hostname", min_len=1, max_len=128)
    ip_raw = require_string(payload.get("ip_address"), "ip_address", min_len=3, max_len=45)
    try:
        ip_normalized = str(ipaddress.ip_address(ip_raw))
    except ValueError as exc:
        raise ValidationError("Field 'ip_address' must be a valid IPv4 or IPv6 address.") from exc
    username = require_string(payload.get("username"), "username", min_len=1, max_len=128)
    agent_version = require_string(payload.get("agent_version"), "agent_version", min_len=1, max_len=32)
    return {
        "hostname": hostname,
        "ip_address": ip_normalized,
        "username": username,
        "agent_version": agent_version,
    }


def process_heartbeat(device: dict[str, Any], data: dict[str, str]) -> dict[str, Any]:
    """Update device liveness and return Contract v2 heartbeat response."""
    update_device_heartbeat(
        device["device_id"],
        hostname=data["hostname"],
        ip_address=data["ip_address"],
        username=data["username"],
        agent_version=data["agent_version"],
    )
    notice_doc = get_db()["settings"].find_one({"key": "notice_text"})
    notice_text = (
        str(notice_doc["value"])
        if notice_doc and isinstance(notice_doc.get("value"), str) and notice_doc["value"].strip()
        else _DEFAULT_NOTICE_TEXT
    )
    return {
        "ok": True,
        "server_time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "settings": {
            "sample_interval_seconds": 10,
            "command_poll_seconds": 5,
            "notice_text": notice_text,
        },
    }


def validate_activity_samples(payload: Any, device: dict[str, Any]) -> list[dict[str, Any]]:
    """Validate POST /api/agent/activity samples (max 100) and minimize fields."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a JSON object.")
    samples = payload.get("samples")
    if not isinstance(samples, list) or len(samples) == 0:
        raise ValidationError("Field 'samples' must be a non-empty list.")
    if len(samples) > 100:
        raise ValidationError("Field 'samples' cannot exceed 100 items per request.")

    cleaned: list[dict[str, Any]] = []
    for item in samples:
        if not isinstance(item, dict):
            raise ValidationError("Each activity sample must be a JSON object.")
        assert_no_unknown_sample_fields(item)

        ts = parse_utc_timestamp(item.get("timestamp"), "timestamp")
        app_name = require_string(item.get("app_name"), "app_name", min_len=1, max_len=128)
        raw_title = require_string(
            item.get("window_title"), "window_title", min_len=0, max_len=512
        )
        # Truncate window title safely to limit stored PII/context.
        window_title = raw_title[:200]

        domain_val = item.get("domain")
        domain = (
            require_string(domain_val, "domain", min_len=1, max_len=253).lower()
            if domain_val is not None
            else None
        )
        url = strip_url_query(item.get("url"))
        registrable_domain = extract_registrable_domain(domain)

        interval = item.get("interval_seconds")
        if isinstance(interval, bool) or not isinstance(interval, int) or not (1 <= interval <= 300):
            raise ValidationError("Field 'interval_seconds' must be an integer between 1 and 300.")

        cleaned.append(
            {
                "device_id": device["device_id"],
                "lab_code": device.get("lab_code", ""),
                "branch": device.get("branch", ""),
                "section": device.get("section", ""),
                "timestamp": ts,
                "app_name": app_name,
                "window_title": window_title,
                "domain": domain,
                "registrable_domain": registrable_domain,
                "url": url,
                "interval_seconds": interval,
                "idempotency_key": compute_idempotency_key(device["device_id"], ts, app_name),
            }
        )
    return cleaned


def store_activity_samples(samples: list[dict[str, Any]]) -> int:
    """Persist validated activity samples idempotently and update device queue-lag."""
    inserted, latest_lag = bulk_store_activity(samples)
    if samples and latest_lag is not None:
        update_device_queue_lag(samples[0]["device_id"], latest_lag)
    return inserted


def process_agent_event(device: dict[str, Any], payload: Any) -> None:
    """Validate and store an agent lifecycle/integrity event."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a JSON object.")
    event_type = validate_choice(payload.get("type"), _ALLOWED_EVENT_TYPES, "type")
    detail = require_string(payload.get("detail"), "detail", min_len=1, max_len=1000)
    ts = parse_utc_timestamp(payload.get("timestamp"), "timestamp")

    get_db()["device_events"].insert_one(
        {
            "device_id": device["device_id"],
            "lab_code": device.get("lab_code", ""),
            "type": event_type,
            "detail": detail,
            "timestamp": ts,
            "received_at": datetime.now(timezone.utc),
        }
    )
    record_device_event_state(device["device_id"], event_type, detail, ts)
    if event_type in {"tamper_suspected", "lock_overridden"}:
        flag_device_tamper(device["device_id"], ts, flag_name=event_type)


def fetch_and_deliver_commands(device_id: str) -> list[dict[str, Any]]:
    """Fetch pending non-expired commands for device_id and mark them delivered."""
    now = datetime.now(timezone.utc)
    col = get_db()["commands"]
    cursor = col.find(
        {
            "device_id": device_id,
            "status": "pending",
            "expires_at": {"$gt": now},
        }
    ).sort("created_at", ASCENDING)

    commands_out: list[dict[str, Any]] = []
    delivered_ids: list[Any] = []
    for doc in cursor:
        delivered_ids.append(doc["_id"])
        commands_out.append(
            {
                "command_id": doc["command_id"],
                "type": doc["type"],
                "params": doc.get("params", {}),
            }
        )

    if delivered_ids:
        col.update_many(
            {"_id": {"$in": delivered_ids}, "status": "pending"},
            {"$set": {"status": "delivered", "delivered_at": now}},
        )

    return commands_out


def record_command_result(device_id: str, command_id: str, payload: Any) -> bool:
    """Record command execution result idempotently; return False if command not found for device."""
    if not isinstance(payload, dict):
        raise ValidationError("Request body must be a JSON object.")
    status = validate_choice(payload.get("status"), _ALLOWED_RESULT_STATUSES, "status")
    detail = require_string(payload.get("detail"), "detail", min_len=1, max_len=1000)

    col = get_db()["commands"]
    cmd = col.find_one({"command_id": command_id, "device_id": device_id})
    if cmd is None:
        return False

    # Idempotency: repeat submissions for already-finished commands succeed without re-applying.
    if cmd.get("status") in {"done", "failed"}:
        return True

    col.update_one(
        {"_id": cmd["_id"]},
        {
            "$set": {
                "status": status,
                "result_detail": detail,
                "completed_at": datetime.now(timezone.utc),
            }
        },
    )
    if cmd.get("type") == "close_tab":
        from app.routes.realtime import emit_tab_response_update
        from app.services.audit_service import log_event

        resp_state = "closed" if status == "done" else "failed"
        get_db()["incidents"].update_many(
            {"auto_command_id": command_id},
            {
                "$set": {
                    "auto_response_status": resp_state,
                    "tab_close_result": detail,
                    "updated_at": datetime.now(timezone.utc),
                }
            },
        )
        log_event(
            actor_id=None,
            action="auto_tab_close_succeeded" if status == "done" else "auto_tab_close_failed",
            target=device_id,
            ip="agent",
            outcome="success" if status == "done" else "failed",
            details={"command_id": command_id, "detail": detail},
        )
        emit_tab_response_update(
            command_id=command_id,
            device_id=device_id,
            status=resp_state,
            detail=detail,
            lab_code=str(cmd.get("lab_code") or ""),
        )
    return True
