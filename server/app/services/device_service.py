"""Device registration, API key lifecycle, status computation, and RBAC scoping."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import secrets
from typing import Any
from pymongo.errors import DuplicateKeyError

from app.models.db import get_db
from app.models.device import (
    clear_device_tamper_flags,
    create_device_record,
    find_device_by_id,
    hash_api_key,
    query_devices,
    update_device_fields,
)
from app.models.indexes import ensure_indexes
from app.models.lab import find_lab_by_code
from app.security.validators import ValidationError, require_string, validate_choice
from app.services.audit_service import log_event

_DEFAULT_BRANCHES: tuple[str, ...] = ("CSE", "IT", "ECE", "EEE", "MECH", "CIVIL", "GENERAL")
_DEFAULT_SECTIONS: tuple[str, ...] = ("A", "B", "C", "D", "LAB")
ONLINE_THRESHOLD_SECONDS = 30


def get_allowed_branches_and_sections() -> tuple[list[str], list[str]]:
    """Read configurable branch/section allow-lists from settings or return defaults."""
    db = get_db()
    b_doc = db["settings"].find_one({"key": "allowed_branches"})
    s_doc = db["settings"].find_one({"key": "allowed_sections"})

    branches = (
        [str(x) for x in b_doc["value"]]
        if b_doc and isinstance(b_doc.get("value"), list) and b_doc["value"]
        else list(_DEFAULT_BRANCHES)
    )
    sections = (
        [str(x) for x in s_doc["value"]]
        if s_doc and isinstance(s_doc.get("value"), list) and s_doc["value"]
        else list(_DEFAULT_SECTIONS)
    )
    return branches, sections


def compute_online_status(device: dict[str, Any], now: datetime | None = None) -> str:
    """Return 'online' if active and last_seen_at is within 30 seconds, else 'offline'."""
    if device.get("status") != "active" or device.get("is_deleted"):
        return "offline"
    last_seen = device.get("last_seen_at")
    if not isinstance(last_seen, datetime):
        return "offline"
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    ref = now or datetime.now(timezone.utc)
    return "online" if (ref - last_seen) <= timedelta(seconds=ONLINE_THRESHOLD_SECONDS) else "offline"


def _generate_device_id() -> str:
    """Generate a permanent unique SCS-<hex> device identifier."""
    return f"SCS-{secrets.token_hex(4).upper()}"


def _assert_user_lab_scope(user: dict[str, Any], lab_code: str) -> None:
    """Enforce assigned_labs boundary for lab_admin/faculty when assigned_labs is configured."""
    role = user.get("role")
    assigned = user.get("assigned_labs") or []
    if role in {"lab_admin", "faculty"} and assigned and lab_code not in assigned:
        raise PermissionError("You do not have access to devices in this lab.")


def register_device(
    *,
    hostname: Any,
    lab_code: Any,
    branch: Any,
    section: Any,
    notes: Any = "",
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Register a new lab device and return (device_doc, raw_api_key_once)."""
    clean_hostname = require_string(hostname, "hostname", min_len=1, max_len=128)
    clean_lab = require_string(lab_code, "lab_code", min_len=1, max_len=64)
    clean_notes = require_string(notes or "", "notes", min_len=0, max_len=500)

    if find_lab_by_code(clean_lab) is None:
        raise ValidationError("Selected lab does not exist.")
    _assert_user_lab_scope(actor_user, clean_lab)

    branches, sections = get_allowed_branches_and_sections()
    clean_branch = validate_choice(branch, branches, "branch")
    clean_section = validate_choice(section, sections, "section")

    raw_api_key = secrets.token_urlsafe(32)
    for _ in range(5):
        device_id = _generate_device_id()
        try:
            created = create_device_record(
                device_id=device_id,
                raw_api_key=raw_api_key,
                lab_code=clean_lab,
                hostname=clean_hostname,
                branch=clean_branch,
                section=clean_section,
                notes=clean_notes,
            )
            break
        except DuplicateKeyError:
            continue
    else:
        raise RuntimeError("Failed to allocate a unique device_id.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="device_registered",
        target=created["device_id"],
        ip=ip_address,
        outcome="success",
        details={"lab_code": clean_lab, "hostname": clean_hostname, "branch": clean_branch, "section": clean_section},
    )
    created.pop("api_key_hash", None)
    return created, raw_api_key


def get_device_for_user(device_id: str, user: dict[str, Any]) -> dict[str, Any]:
    """Fetch a single non-deleted device, enforcing lab scope and computing online status."""
    clean_id = require_string(device_id, "device_id", min_len=3, max_len=64)
    device = find_device_by_id(clean_id)
    if device is None or device.get("is_deleted"):
        raise ValidationError("Device not found.")
    _assert_user_lab_scope(user, str(device.get("lab_code", "")))
    device.pop("api_key_hash", None)
    device["online_status"] = compute_online_status(device)
    return device


def list_devices_filtered(
    user: dict[str, Any],
    *,
    search: Any = "",
    lab_code: Any = "",
    branch: Any = "",
    section: Any = "",
    online_filter: Any = "",
    active_filter: Any = "",
    page: int = 1,
    per_page: int = 20,
) -> dict[str, Any]:
    """Return paginated, filtered devices scoped to the user's role."""
    query: dict[str, Any] = {"is_deleted": {"$ne": True}}

    role = user.get("role")
    assigned = user.get("assigned_labs") or []
    if role in {"lab_admin", "faculty"} and assigned:
        query["lab_code"] = {"$in": assigned}

    if isinstance(lab_code, str) and lab_code.strip():
        requested_lab = lab_code.strip()
        if role in {"lab_admin", "faculty"} and assigned and requested_lab not in assigned:
            query["lab_code"] = "__none__"
        else:
            query["lab_code"] = requested_lab

    if isinstance(branch, str) and branch.strip():
        query["branch"] = branch.strip()
    if isinstance(section, str) and section.strip():
        query["section"] = section.strip()
    if isinstance(active_filter, str) and active_filter.strip() in {"active", "inactive"}:
        query["status"] = "active" if active_filter.strip() == "active" else {"$ne": "active"}

    if isinstance(search, str) and search.strip():
        escaped = re.escape(search.strip()[:64])
        query["$or"] = [
            {"device_id": {"$regex": escaped, "$options": "i"}},
            {"hostname": {"$regex": escaped, "$options": "i"}},
        ]

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=ONLINE_THRESHOLD_SECONDS)
    if isinstance(online_filter, str) and online_filter.strip() == "online":
        query["status"] = "active"
        query["last_seen_at"] = {"$gte": cutoff}
    elif isinstance(online_filter, str) and online_filter.strip() == "offline":
        query["$and"] = query.get("$and", []) + [
            {"$or": [{"status": {"$ne": "active"}}, {"last_seen_at": {"$lt": cutoff}}, {"last_seen_at": None}]}
        ]

    page = max(1, page)
    skip = (page - 1) * per_page
    items, total = query_devices(query, skip=skip, limit=per_page)
    for item in items:
        item["online_status"] = compute_online_status(item, now=now)

    total_pages = max(1, (total + per_page - 1) // per_page)
    return {
        "items": items,
        "total": total,
        "page": page,
        "total_pages": total_pages,
    }


def update_device_metadata(
    device_id: str,
    *,
    lab_code: Any,
    branch: Any,
    section: Any,
    notes: Any = "",
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Edit mutable device fields (never device_id)."""
    existing = get_device_for_user(device_id, actor_user)
    clean_lab = require_string(lab_code, "lab_code", min_len=1, max_len=64)
    if find_lab_by_code(clean_lab) is None:
        raise ValidationError("Selected lab does not exist.")
    _assert_user_lab_scope(actor_user, clean_lab)

    branches, sections = get_allowed_branches_and_sections()
    clean_branch = validate_choice(branch, branches, "branch")
    clean_section = validate_choice(section, sections, "section")
    clean_notes = require_string(notes or "", "notes", min_len=0, max_len=500)

    updated = update_device_fields(
        existing["device_id"],
        {
            "lab_code": clean_lab,
            "branch": clean_branch,
            "section": clean_section,
            "notes": clean_notes,
        },
    )
    if updated is None:
        raise ValidationError("Device not found.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="device_updated",
        target=existing["device_id"],
        ip=ip_address,
        outcome="success",
        details={"lab_code": clean_lab, "branch": clean_branch, "section": clean_section},
    )
    updated.pop("api_key_hash", None)
    return updated


def regenerate_device_api_key(
    device_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Generate a new API key, immediately invalidating the previous hash."""
    existing = get_device_for_user(device_id, actor_user)
    raw_api_key = secrets.token_urlsafe(32)
    updated = update_device_fields(
        existing["device_id"],
        {"api_key_hash": hash_api_key(raw_api_key)},
    )
    if updated is None:
        raise ValidationError("Device not found.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="device_key_regenerated",
        target=existing["device_id"],
        ip=ip_address,
        outcome="success",
    )
    updated.pop("api_key_hash", None)
    return updated, raw_api_key


def set_device_active_status(
    device_id: str,
    *,
    active: bool,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Activate or deactivate a registered device."""
    existing = get_device_for_user(device_id, actor_user)
    new_status = "active" if active else "inactive"
    updated = update_device_fields(existing["device_id"], {"status": new_status})
    if updated is None:
        raise ValidationError("Device not found.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="device_reactivated" if active else "device_deactivated",
        target=existing["device_id"],
        ip=ip_address,
        outcome="success",
        details={"status": new_status},
    )
    updated.pop("api_key_hash", None)
    return updated


def soft_delete_device(
    device_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> None:
    """Soft-delete a device so historical activity/incidents/audit logs remain intact."""
    existing = get_device_for_user(device_id, actor_user)
    update_device_fields(
        existing["device_id"],
        {
            "is_deleted": True,
            "status": "deleted",
            "deleted_at": datetime.now(timezone.utc),
        },
    )
    log_event(
        actor_id=actor_user.get("_id"),
        action="device_deleted",
        target=existing["device_id"],
        ip=ip_address,
        outcome="success",
    )


def _parse_semver(version_str: str | None) -> tuple[int, ...]:
    """Parse dotted numeric version strings for comparison."""
    if not version_str:
        return (0,)
    parts: list[int] = []
    for token in str(version_str).strip().split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


def get_system_retention_and_version_settings() -> dict[str, Any]:
    """Read activity_retention_days and min_agent_version from settings."""
    db = get_db()
    ret_doc = db["settings"].find_one({"key": "activity_retention_days"})
    ver_doc = db["settings"].find_one({"key": "min_agent_version"})
    retention_days = (
        int(ret_doc["value"])
        if ret_doc and isinstance(ret_doc.get("value"), int)
        else 30
    )
    min_version = (
        str(ver_doc["value"])
        if ver_doc and isinstance(ver_doc.get("value"), str) and ver_doc["value"].strip()
        else "1.0.0"
    )
    return {"activity_retention_days": retention_days, "min_agent_version": min_version}


def update_system_retention_and_version_settings(
    *,
    retention_days: Any,
    min_agent_version: Any,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Validate and save retention days (7-365) and min_agent_version, updating TTL index."""
    try:
        days_int = int(retention_days)
    except (TypeError, ValueError) as exc:
        raise ValidationError("Retention days must be an integer between 7 and 365.") from exc
    if not (7 <= days_int <= 365):
        raise ValidationError("Retention days must be between 7 and 365.")

    clean_ver = require_string(min_agent_version, "min_agent_version", min_len=1, max_len=32)
    if not re.fullmatch(r"\d+(\.\d+){0,2}", clean_ver):
        raise ValidationError("Minimum agent version must look like 1.0.0.")

    db = get_db()
    now = datetime.now(timezone.utc)
    db["settings"].update_one(
        {"key": "activity_retention_days"},
        {"$set": {"key": "activity_retention_days", "value": days_int, "updated_at": now}},
        upsert=True,
    )
    db["settings"].update_one(
        {"key": "min_agent_version"},
        {"$set": {"key": "min_agent_version", "value": clean_ver, "updated_at": now}},
        upsert=True,
    )
    ensure_indexes(db=db, activity_retention_days=days_int)

    log_event(
        actor_id=actor_user.get("_id"),
        action="settings_updated",
        target="retention_and_agent_version",
        ip=ip_address,
        outcome="success",
        details={"activity_retention_days": days_int, "min_agent_version": clean_ver},
    )
    return {"activity_retention_days": days_int, "min_agent_version": clean_ver}


def compute_device_health(device: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    """Compute overall device health state and telemetry summary from real data."""
    sys_cfg = get_system_retention_and_version_settings()
    min_ver = sys_cfg["min_agent_version"]

    tamper_flags = list(device.get("tamper_flags") or [])
    tamper_suspected = bool(device.get("tamper_suspected") or tamper_flags)
    online_status = compute_online_status(device, now=now)
    agent_version = device.get("agent_version")

    if tamper_suspected:
        health_state = "tamper_suspected"
    elif online_status != "online":
        health_state = "stale"
    elif agent_version and _parse_semver(agent_version) < _parse_semver(min_ver):
        health_state = "outdated_version"
    else:
        health_state = "healthy"

    last_seen = device.get("last_seen_at")
    last_event = device.get("last_event")
    last_event_out = None
    if isinstance(last_event, dict):
        ts = last_event.get("timestamp")
        last_event_out = {
            "type": last_event.get("type"),
            "detail": last_event.get("detail"),
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(ts, datetime) else None,
        }

    return {
        "health_state": health_state,
        "online_status": online_status,
        "agent_version": agent_version,
        "min_expected_version": min_ver,
        "last_seen_at": last_seen.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(last_seen, datetime) else None,
        "last_event": last_event_out,
        "tamper_suspected": tamper_suspected,
        "tamper_flags": tamper_flags,
        "queue_lag_seconds": device.get("queue_lag_seconds"),
    }


def clear_device_tamper(
    device_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Clear tamper flags on a device and record an audit entry."""
    existing = get_device_for_user(device_id, actor_user)
    updated = clear_device_tamper_flags(existing["device_id"])
    if updated is None:
        raise ValidationError("Device not found.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="device_tamper_cleared",
        target=existing["device_id"],
        ip=ip_address,
        outcome="success",
    )
    updated.pop("api_key_hash", None)
    return updated
