"""Incident management, automatic faculty identification, lifecycle, and RBAC scoping."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any
from bson import ObjectId
from pymongo import DESCENDING, ReturnDocument
from pymongo.database import Database

from app.models.db import get_db
from app.models.device import find_device_by_id
from app.models.lab import find_lab_by_code
from app.security.validators import ValidationError, require_string, validate_choice
from app.services.audit_service import log_event
from app.services.timetable_service import get_active_entry

INCIDENT_STATUSES: tuple[str, ...] = (
    "open",
    "acknowledged",
    "resolved",
    "escalated",
    "admin_intervention_requested",
    "false_positive",
)

_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"acknowledged", "resolved", "escalated", "admin_intervention_requested", "false_positive"}),
    "acknowledged": frozenset({"resolved", "escalated", "admin_intervention_requested", "false_positive"}),
    "escalated": frozenset({"acknowledged", "resolved", "admin_intervention_requested", "false_positive"}),
    "admin_intervention_requested": frozenset({"acknowledged", "resolved", "escalated", "false_positive"}),
    "resolved": frozenset(),
    "false_positive": frozenset(),
}


def resolve_incident_assignee(
    *,
    device_id: str,
    started_at: datetime,
    db: Database | None = None,
) -> dict[str, Any]:
    """Identify responsible faculty from approved timetables, with lab_admin -> unassigned fallback."""
    target_db = db if db is not None else get_db()
    device = target_db["devices"].find_one({"device_id": device_id}) or {}
    lab_code = str(device.get("lab_code") or "")
    branch = str(device.get("branch") or "")
    section = str(device.get("section") or "")

    # 1. Look up approved timetable entry (applying Holiday > Cancellation > Substitution > Normal).
    if branch and section:
        tt_res = get_active_entry(branch, section, lab_code or None, started_at, db=target_db)
        if tt_res.get("status") in {"scheduled", "substituted"} and tt_res.get("faculty_id") is not None:
            fac_doc = target_db["faculty"].find_one({"_id": tt_res["faculty_id"]})
            if fac_doc is not None:
                reason = (
                    "timetable substitution"
                    if tt_res["status"] == "substituted"
                    else "timetable match"
                )
                return {
                    "assigned_to": fac_doc.get("user_id"),
                    "assigned_faculty_id": fac_doc["_id"],
                    "assigned_to_name": fac_doc.get("name", ""),
                    "assigned_to_email": fac_doc.get("email", ""),
                    "assignment_source": "faculty",
                    "assignment_reason": reason,
                }

    # 2. Fallback to Lab Administrator if configured for this lab.
    if lab_code:
        lab_doc = target_db["labs"].find_one({"lab_code": lab_code, "is_deleted": {"$ne": True}})
        lab_admin_user = None
        if lab_doc and lab_doc.get("lab_admin_user_id"):
            lab_admin_user = target_db["users"].find_one(
                {"_id": lab_doc["lab_admin_user_id"], "is_active": True}
            )
        if lab_admin_user is None:
            lab_admin_user = target_db["users"].find_one(
                {"role": "lab_admin", "is_active": True, "assigned_labs": lab_code}
            )
        if lab_admin_user is not None:
            return {
                "assigned_to": lab_admin_user["_id"],
                "assigned_faculty_id": None,
                "assigned_to_name": lab_admin_user.get("name", ""),
                "assigned_to_email": lab_admin_user.get("email", ""),
                "assignment_source": "lab_admin",
                "assignment_reason": "lab administrator fallback",
            }

    # 3. Unassigned fallback when no timetable or lab administrator match exists.
    return {
        "assigned_to": None,
        "assigned_faculty_id": None,
        "assigned_to_name": "",
        "assigned_to_email": "",
        "assignment_source": "unassigned",
        "assignment_reason": "no timetable match",
    }


def _scope_query_for_user(user: dict[str, Any], db: Database) -> dict[str, Any]:
    """Build MongoDB filter enforcing backend RBAC visibility per role."""
    role = user.get("role")
    if role in {"super_admin", "college_admin"}:
        return {}

    if role == "lab_admin":
        assigned_labs = user.get("assigned_labs") or []
        if assigned_labs:
            return {"$or": [{"lab_code": {"$in": assigned_labs}}, {"assigned_to": user["_id"]}]}
        return {"assigned_to": user["_id"]}

    if role == "faculty":
        or_clauses: list[dict[str, Any]] = [{"assigned_to": user["_id"]}]
        fac_doc = db["faculty"].find_one({"user_id": user["_id"]})
        if fac_doc is not None:
            or_clauses.append({"assigned_faculty_id": fac_doc["_id"]})
        assigned_labs = user.get("assigned_labs") or []
        if assigned_labs:
            or_clauses.append({"lab_code": {"$in": assigned_labs}})
        return {"$or": or_clauses}

    return {"_id": None}


def can_user_access_incident(user: dict[str, Any], incident: dict[str, Any], db: Database | None = None) -> bool:
    """Return True if the user is authorized to view/act on this specific incident."""
    target_db = db if db is not None else get_db()
    role = user.get("role")
    if role in {"super_admin", "college_admin"}:
        return True
    if incident.get("assigned_to") == user.get("_id"):
        return True
    assigned_labs = user.get("assigned_labs") or []
    if role == "lab_admin" and assigned_labs and incident.get("lab_code") in assigned_labs:
        return True
    if role == "faculty":
        fac_doc = target_db["faculty"].find_one({"user_id": user.get("_id")})
        if fac_doc and incident.get("assigned_faculty_id") == fac_doc["_id"]:
            return True
        if assigned_labs and incident.get("lab_code") in assigned_labs:
            return True
    return False


def get_incident_for_user(incident_id: str, user: dict[str, Any], db: Database | None = None) -> dict[str, Any]:
    """Fetch a single incident and enforce backend role/lab/assignment access."""
    target_db = db if db is not None else get_db()
    if not ObjectId.is_valid(incident_id):
        raise ValidationError("Incident not found.")
    inc = target_db["incidents"].find_one({"_id": ObjectId(incident_id)})
    if inc is None:
        raise ValidationError("Incident not found.")
    if not can_user_access_incident(user, inc, db=target_db):
        raise PermissionError("You do not have permission to access this incident.")
    return inc


def list_incidents_filtered(
    user: dict[str, Any],
    *,
    status: str = "",
    category: str = "",
    lab_code: str = "",
    branch: str = "",
    section: str = "",
    severity: str = "",
    assignee: str = "",
    start_date: str = "",
    end_date: str = "",
    search: str = "",
    page: int = 1,
    per_page: int = 20,
    db: Database | None = None,
) -> dict[str, Any]:
    """Return paginated, filtered incidents scoped to the user's role."""
    target_db = db if db is not None else get_db()
    clauses: list[dict[str, Any]] = []

    scope_q = _scope_query_for_user(user, target_db)
    if scope_q:
        clauses.append(scope_q)

    if status.strip():
        clauses.append({"status": status.strip()})
    if category.strip():
        clauses.append({"category": category.strip()})
    if lab_code.strip():
        clauses.append({"lab_code": lab_code.strip()})
    if branch.strip():
        clauses.append({"branch": branch.strip()})
    if section.strip():
        clauses.append({"section": section.strip()})
    if severity.strip():
        clauses.append({"severity": severity.strip()})
    if assignee.strip():
        if assignee.strip() == "unassigned":
            clauses.append({"assignment_source": "unassigned"})
        elif ObjectId.is_valid(assignee.strip()):
            oid = ObjectId(assignee.strip())
            clauses.append({"$or": [{"assigned_to": oid}, {"assigned_faculty_id": oid}]})

    if start_date.strip() or end_date.strip():
        ts_q: dict[str, Any] = {}
        if start_date.strip():
            ts_q["$gte"] = datetime.fromisoformat(start_date.strip() + "T00:00:00+00:00")
        if end_date.strip():
            ts_q["$lte"] = datetime.fromisoformat(end_date.strip() + "T23:59:59+00:00")
        clauses.append({"created_at": ts_q})

    if search.strip():
        esc = re.escape(search.strip()[:64])
        clauses.append(
            {
                "$or": [
                    {"device_id": {"$regex": esc, "$options": "i"}},
                    {"trigger_detail": {"$regex": esc, "$options": "i"}},
                    {"matched_rule": {"$regex": esc, "$options": "i"}},
                ]
            }
        )

    final_q: dict[str, Any] = {"$and": clauses} if clauses else {}
    col = target_db["incidents"]
    total = col.count_documents(final_q)
    page = max(1, page)
    skip = (page - 1) * per_page
    items = list(col.find(final_q).sort("created_at", DESCENDING).skip(skip).limit(per_page))

    return {
        "items": items,
        "total": int(total),
        "page": page,
        "total_pages": max(1, (total + per_page - 1) // per_page),
    }


def transition_incident_status(
    incident_id: str,
    *,
    new_status: Any,
    resolution_notes: Any = "",
    force: bool = False,
    add_training_feedback: bool = False,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Validate and apply an incident lifecycle transition with audit logging."""
    target_db = db if db is not None else get_db()
    inc = get_incident_for_user(incident_id, actor_user, db=target_db)
    target_status = validate_choice(new_status, INCIDENT_STATUSES, "status")
    current_status = str(inc.get("status", "open"))

    if force:
        if actor_user.get("role") not in {"super_admin", "college_admin"}:
            raise PermissionError("Only administrators can force-resolve incidents.")
        if target_status != "resolved":
            raise ValidationError("Force action is only supported for resolving incidents.")
    else:
        allowed_next = _ALLOWED_TRANSITIONS.get(current_status, frozenset())
        if target_status not in allowed_next:
            raise ValidationError(
                f"Invalid lifecycle transition from '{current_status}' to '{target_status}'."
            )

    notes_clean = require_string(resolution_notes or "", "resolution_notes", min_len=0, max_len=1000)
    if target_status in {"resolved", "false_positive"} and not notes_clean:
        raise ValidationError("Resolution notes are required when resolving or marking false positive.")

    now = datetime.now(timezone.utc)
    updates: dict[str, Any] = {
        "status": target_status,
        "updated_at": now,
        "last_actor_id": actor_user.get("_id"),
    }
    if notes_clean:
        updates["resolution_notes"] = notes_clean
    if target_status in {"resolved", "false_positive"}:
        updates["resolved_at"] = now
        updates["resolved_by"] = actor_user.get("_id")

    updated = target_db["incidents"].find_one_and_update(
        {"_id": inc["_id"]},
        {"$set": updates},
        return_document=ReturnDocument.AFTER,
    )

    # Optionally feed confirmed false positive back into training_samples as 'safe'.
    if target_status == "false_positive" and add_training_feedback:
        text = str(inc.get("trigger_detail") or "").strip()
        if text:
            target_db["training_samples"].insert_one(
                {
                    "text": text[:500],
                    "label": "safe",
                    "source": "false_positive_feedback",
                    "incident_id": inc["_id"],
                    "created_at": now,
                }
            )

    log_event(
        actor_id=actor_user.get("_id"),
        action="incident_status_changed",
        target=str(inc["_id"]),
        ip=ip_address,
        outcome="success",
        details={
            "from": current_status,
            "to": target_status,
            "force": force,
            "training_feedback": bool(target_status == "false_positive" and add_training_feedback),
        },
    )
    return updated


def reassign_incident(
    incident_id: str,
    *,
    assignee_user_id: Any,
    reason: Any,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Reassign an incident to another user and append to reassignment_history."""
    if actor_user.get("role") not in {"super_admin", "college_admin"}:
        raise PermissionError("Only administrators can reassign incidents.")

    target_db = db if db is not None else get_db()
    inc = get_incident_for_user(incident_id, actor_user, db=target_db)
    uid_str = require_string(assignee_user_id, "assignee_user_id", min_len=12, max_len=32)
    if not ObjectId.is_valid(uid_str):
        raise ValidationError("Invalid assignee user ID.")
    target_user = target_db["users"].find_one({"_id": ObjectId(uid_str), "is_active": True})
    if target_user is None:
        raise ValidationError("Target user does not exist or is inactive.")
    clean_reason = require_string(reason, "reason", min_len=2, max_len=300)

    now = datetime.now(timezone.utc)
    hist_entry = {
        "from_assignee": inc.get("assigned_to_name") or inc.get("assignment_source"),
        "to_assignee": target_user.get("name") or target_user.get("email"),
        "reason": clean_reason,
        "actor_id": actor_user.get("_id"),
        "timestamp": now,
    }
    updated = target_db["incidents"].find_one_and_update(
        {"_id": inc["_id"]},
        {
            "$set": {
                "assigned_to": target_user["_id"],
                "assigned_to_name": target_user.get("name", ""),
                "assigned_to_email": target_user.get("email", ""),
                "assignment_source": "manual_reassignment",
                "assignment_reason": clean_reason,
                "updated_at": now,
            },
            "$push": {"reassignment_history": hist_entry},
        },
        return_document=ReturnDocument.AFTER,
    )

    log_event(
        actor_id=actor_user.get("_id"),
        action="incident_reassigned",
        target=str(inc["_id"]),
        ip=ip_address,
        outcome="success",
        details={"to_user": target_user.get("email"), "reason": clean_reason},
    )
    return updated


def get_incident_detail_context(incident: dict[str, Any], db: Database | None = None) -> dict[str, Any]:
    """Gather activity timeline, email_logs, and command history for incident detail view."""
    target_db = db if db is not None else get_db()
    device_id = incident["device_id"]
    started_at = incident.get("started_at") or incident.get("created_at")
    window_start = started_at - timedelta(minutes=5) if isinstance(started_at, datetime) else None

    act_q: dict[str, Any] = {"device_id": device_id}
    if window_start is not None:
        act_q["timestamp"] = {"$gte": window_start}
    timeline = list(target_db["activity"].find(act_q).sort("timestamp", DESCENDING).limit(25))
    email_logs = list(target_db["email_logs"].find({"incident_id": incident["_id"]}).sort("created_at", DESCENDING).limit(10))
    commands = list(target_db["commands"].find({"device_id": device_id}).sort("created_at", DESCENDING).limit(15))
    return {
        "timeline": timeline,
        "email_logs": email_logs,
        "commands": commands,
    }
