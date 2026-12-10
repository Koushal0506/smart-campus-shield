"""Device command management (strict 6-command whitelist, validation, RBAC, expiry)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any
import uuid
from bson import ObjectId
from pymongo import DESCENDING
from pymongo.database import Database

from app.models.db import get_db
from app.models.device import find_device_by_id
from app.security.permissions import role_has_permission
from app.security.validators import ValidationError, require_string, validate_choice
from app.services.audit_service import log_event
from app.services.timetable_service import get_active_entry

ALLOWED_COMMAND_TYPES: tuple[str, ...] = (
    "warn",
    "kill_process",
    "lock",
    "unlock",
    "block_domain",
    "unblock_domain",
    "close_tab",
)

COMMAND_STATUSES: tuple[str, ...] = (
    "pending",
    "delivered",
    "done",
    "failed",
    "expired",
    "cancelled",
)

PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "idle",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "taskmgr.exe",
        "conhost.exe",
    }
)

_PROCESS_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def validate_command_params(command_type: str, raw_params: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalize parameters for the 6 allowed command types."""
    ctype = validate_choice(command_type, ALLOWED_COMMAND_TYPES, "type")
    params = raw_params if isinstance(raw_params, dict) else {}

    if ctype == "warn":
        msg = require_string(params.get("message"), "message", min_len=1, max_len=200)
        return {"message": msg}

    if ctype == "kill_process":
        proc = require_string(params.get("process_name"), "process_name", min_len=1, max_len=64)
        if any(ch in proc for ch in ("/", "\\", ":", "*", "?", " ")):
            raise ValidationError("process_name must be an exact executable name without paths or wildcards.")
        if not _PROCESS_NAME_RE.fullmatch(proc):
            raise ValidationError("Invalid process_name format.")
        if proc.lower() in PROTECTED_PROCESS_NAMES:
            raise ValidationError(f"Process '{proc}' is protected and cannot be terminated.")
        return {"process_name": proc}

    if ctype == "lock":
        dur_raw = params.get("duration_minutes")
        if isinstance(dur_raw, bool):
            raise ValidationError("duration_minutes must be an integer between 1 and 120.")
        try:
            dur = int(dur_raw)
        except (TypeError, ValueError) as exc:
            raise ValidationError("duration_minutes must be an integer between 1 and 120.") from exc
        if not (1 <= dur <= 120):
            raise ValidationError("duration_minutes must be between 1 and 120.")
        return {"duration_minutes": dur}

    if ctype == "unlock":
        if params:
            raise ValidationError("unlock command does not accept extra parameters.")
        return {}

    if ctype in {"block_domain", "unblock_domain"}:
        dom = require_string(params.get("domain"), "domain", min_len=3, max_len=253).lower()
        if not _DOMAIN_RE.fullmatch(dom):
            raise ValidationError("Invalid domain format (provide hostname only, e.g. example.com).")
        return {"domain": dom}

    if ctype == "close_tab":
        dom = require_string(params.get("domain"), "domain", min_len=3, max_len=253).lower()
        if not _DOMAIN_RE.fullmatch(dom):
            raise ValidationError("Invalid domain format for close_tab.")
        inc_id = require_string(params.get("incident_id"), "incident_id", min_len=1, max_len=64)
        tab_id = params.get("tab_id")
        if tab_id is not None:
            if isinstance(tab_id, bool) or not isinstance(tab_id, int) or tab_id < 1:
                raise ValidationError("tab_id must be a positive integer or null.")
        warn_before = bool(params.get("warn_before_close", True))
        reason = require_string(params.get("reason") or "Restricted policy", "reason", min_len=1, max_len=200)
        return {
            "domain": dom,
            "incident_id": inc_id,
            "tab_id": tab_id,
            "warn_before_close": warn_before,
            "reason": reason,
        }

    raise ValidationError("Unsupported command type.")


def _faculty_has_active_class_in_lab(user: dict[str, Any], device: dict[str, Any], db: Database) -> bool:
    """Return True if the faculty user has an active approved class in the device's lab."""
    fac_doc = db["faculty"].find_one({"user_id": user.get("_id"), "is_active": True})
    if fac_doc is None:
        return False
    branch = str(device.get("branch") or "")
    section = str(device.get("section") or "")
    lab_code = str(device.get("lab_code") or "")
    if not (branch and section and lab_code):
        return False
    res = get_active_entry(branch, section, lab_code, datetime.now(timezone.utc), db=db)
    return res.get("status") in {"scheduled", "substituted"} and res.get("faculty_id") == fac_doc["_id"]


def _faculty_has_assigned_incident_on_device(user: dict[str, Any], device_id: str, db: Database) -> bool:
    """Return True if an active incident on device_id is assigned to this faculty user."""
    fac_doc = db["faculty"].find_one({"user_id": user.get("_id")})
    or_q: list[dict[str, Any]] = [{"assigned_to": user.get("_id")}]
    if fac_doc is not None:
        or_q.append({"assigned_faculty_id": fac_doc["_id"]})
    inc = db["incidents"].find_one(
        {
            "device_id": device_id,
            "status": {"$in": ["open", "acknowledged", "escalated", "admin_intervention_requested"]},
            "$or": or_q,
        }
    )
    return inc is not None


def assert_can_issue_command(
    user: dict[str, Any],
    device: dict[str, Any],
    command_type: str,
    db: Database,
) -> None:
    """Enforce backend role permission and lab/incident scope for issuing a command."""
    role = user.get("role")
    if not role_has_permission(role, f"commands.{command_type}"):
        raise PermissionError(f"Role '{role}' is not permitted to issue '{command_type}'.")

    if role in {"super_admin", "college_admin"}:
        return

    assigned_labs = user.get("assigned_labs") or []
    if role == "lab_admin":
        if assigned_labs and device.get("lab_code") not in assigned_labs:
            raise PermissionError("Lab Administrator can only control devices in assigned labs.")
        return

    if role == "faculty":
        if _faculty_has_active_class_in_lab(user, device, db):
            return
        if _faculty_has_assigned_incident_on_device(user, device["device_id"], db):
            return
        raise PermissionError(
            "Faculty can only control devices in their active class lab or assigned incidents."
        )

    raise PermissionError("Permission denied.")


def issue_command(
    *,
    device_id: Any,
    command_type: Any,
    raw_params: dict[str, Any] | None = None,
    incident_id: Any = None,
    ttl_seconds: int = 120,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Validate permissions and parameters, then queue a command for agent polling."""
    target_db = db if db is not None else get_db()
    clean_dev_id = require_string(device_id, "device_id", min_len=3, max_len=64)
    device = target_db["devices"].find_one({"device_id": clean_dev_id})
    if device is None or device.get("is_deleted"):
        raise ValidationError("Device not found.")
    if device.get("status") != "active":
        raise ValidationError("Cannot issue command to an inactive device.")

    clean_type = validate_choice(command_type, ALLOWED_COMMAND_TYPES, "type")
    assert_can_issue_command(actor_user, device, clean_type, target_db)
    clean_params = validate_command_params(clean_type, raw_params)

    inc_oid: ObjectId | None = None
    if isinstance(incident_id, ObjectId):
        inc_oid = incident_id
    elif isinstance(incident_id, str) and incident_id.strip():
        if not ObjectId.is_valid(incident_id.strip()):
            raise ValidationError("Invalid incident_id.")
        inc_oid = ObjectId(incident_id.strip())

    now = datetime.now(timezone.utc)
    doc = {
        "command_id": f"cmd_{uuid.uuid4().hex[:12]}",
        "device_id": clean_dev_id,
        "lab_code": device.get("lab_code", ""),
        "type": clean_type,
        "params": clean_params,
        "status": "pending",
        "created_by": actor_user.get("_id"),
        "created_by_email": actor_user.get("email", ""),
        "created_at": now,
        "expires_at": now + timedelta(seconds=max(30, int(ttl_seconds))),
        "delivered_at": None,
        "result_detail": None,
        "incident_id": inc_oid,
    }
    res = target_db["commands"].insert_one(doc)
    doc["_id"] = res.inserted_id

    log_event(
        actor_id=actor_user.get("_id"),
        action="command_created",
        target=clean_dev_id,
        ip=ip_address,
        outcome="success",
        details={"command_id": doc["command_id"], "type": clean_type, "params": clean_params},
    )
    return doc


def issue_bulk_warn(
    *,
    lab_code: Any,
    message: Any,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> list[dict[str, Any]]:
    """Issue a warn command to all active devices in an authorized lab."""
    target_db = db if db is not None else get_db()
    clean_lab = require_string(lab_code, "lab_code", min_len=1, max_len=64)
    devices = list(
        target_db["devices"].find(
            {"lab_code": clean_lab, "status": "active", "is_deleted": {"$ne": True}}
        )
    )
    if not devices:
        raise ValidationError("No active devices found in the selected lab.")

    issued: list[dict[str, Any]] = []
    for dev in devices:
        issued.append(
            issue_command(
                device_id=dev["device_id"],
                command_type="warn",
                raw_params={"message": message},
                actor_user=actor_user,
                ip_address=ip_address,
                db=target_db,
            )
        )
    return issued


def expire_pending_commands(db: Database | None = None, *, now: datetime | None = None) -> int:
    """Mark expired pending commands as 'expired'."""
    target_db = db if db is not None else get_db()
    ref = now or datetime.now(timezone.utc)
    res = target_db["commands"].update_many(
        {"status": "pending", "expires_at": {"$lte": ref}},
        {"$set": {"status": "expired", "updated_at": ref}},
    )
    return int(res.modified_count)


def cancel_command(
    command_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> bool:
    """Cancel a pending command if the actor is authorized."""
    target_db = db if db is not None else get_db()
    cmd = target_db["commands"].find_one({"command_id": command_id})
    if cmd is None or cmd.get("status") != "pending":
        return False
    device = target_db["devices"].find_one({"device_id": cmd["device_id"]}) or {}
    assert_can_issue_command(actor_user, device, cmd["type"], target_db)

    target_db["commands"].update_one(
        {"_id": cmd["_id"], "status": "pending"},
        {"$set": {"status": "cancelled", "updated_at": datetime.now(timezone.utc)}},
    )
    log_event(
        actor_id=actor_user.get("_id"),
        action="command_cancelled",
        target=command_id,
        ip=ip_address,
        outcome="success",
        details={"device_id": cmd["device_id"]},
    )
    return True


def list_commands_filtered(
    user: dict[str, Any],
    *,
    device_id: str = "",
    command_type: str = "",
    status: str = "",
    page: int = 1,
    per_page: int = 20,
    db: Database | None = None,
) -> dict[str, Any]:
    """List commands scoped to the user's role with filters and pagination."""
    target_db = db if db is not None else get_db()
    expire_pending_commands(db=target_db)

    query: dict[str, Any] = {}
    role = user.get("role")
    assigned_labs = user.get("assigned_labs") or []
    if role == "lab_admin" and assigned_labs:
        query["lab_code"] = {"$in": assigned_labs}
    elif role == "faculty":
        query["created_by"] = user.get("_id")

    if device_id.strip():
        query["device_id"] = device_id.strip()
    if command_type.strip():
        query["type"] = command_type.strip()
    if status.strip():
        query["status"] = status.strip()

    col = target_db["commands"]
    total = col.count_documents(query)
    page = max(1, page)
    skip = (page - 1) * per_page
    items = list(col.find(query).sort("created_at", DESCENDING).skip(skip).limit(per_page))
    return {
        "items": items,
        "total": int(total),
        "page": page,
        "total_pages": max(1, (total + per_page - 1) // per_page),
    }
