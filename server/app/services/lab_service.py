"""Lab CRUD service with uniqueness validation and audit logging."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any
from pymongo.errors import DuplicateKeyError

from app.models.lab import (
    find_lab_by_code,
    find_lab_by_id,
    find_lab_by_name,
    insert_lab,
    list_labs,
    update_lab_fields,
)
from app.security.validators import ValidationError, require_string
from app.services.audit_service import log_event


def _slug_lab_code(name: str) -> str:
    """Derive a clean uppercase lab_code from a lab name."""
    slug = re.sub(r"[^A-Za-z0-9]+", "-", name.strip().upper()).strip("-")
    return slug[:32] or "LAB"


def get_labs_for_user(user: dict[str, Any]) -> list[dict[str, Any]]:
    """Return labs visible to the user (scoped for faculty/lab_admin if assigned_labs is set)."""
    role = user.get("role")
    assigned = user.get("assigned_labs") or []
    if role in {"faculty", "lab_admin"} and assigned:
        return list_labs(lab_codes=assigned)
    return list_labs()


def create_lab(
    *,
    name: Any,
    building: Any,
    room: Any,
    notes: Any = "",
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Validate and create a new lab with unique name."""
    clean_name = require_string(name, "name", min_len=2, max_len=100)
    clean_building = require_string(building, "building", min_len=1, max_len=80)
    clean_room = require_string(room, "room", min_len=1, max_len=40)
    clean_notes = require_string(notes or "", "notes", min_len=0, max_len=500)

    if find_lab_by_name(clean_name) is not None:
        raise ValidationError("A lab with this name already exists.")

    lab_code = _slug_lab_code(clean_name)
    if find_lab_by_code(lab_code) is not None:
        lab_code = f"{lab_code[:24]}-{int(datetime.now(timezone.utc).timestamp()) % 10000}"

    now = datetime.now(timezone.utc)
    doc = {
        "lab_code": lab_code,
        "name": clean_name,
        "building": clean_building,
        "room": clean_room,
        "notes": clean_notes,
        "is_deleted": False,
        "created_at": now,
        "updated_at": now,
    }
    try:
        created = insert_lab(doc)
    except DuplicateKeyError as exc:
        raise ValidationError("A lab with this name or code already exists.") from exc

    log_event(
        actor_id=actor_user.get("_id"),
        action="lab_created",
        target=lab_code,
        ip=ip_address,
        outcome="success",
        details={"name": clean_name, "building": clean_building, "room": clean_room},
    )
    return created


def update_lab(
    lab_id: str,
    *,
    name: Any,
    building: Any,
    room: Any,
    notes: Any = "",
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Update lab metadata while enforcing unique lab names."""
    existing = find_lab_by_id(lab_id)
    if existing is None:
        raise ValidationError("Lab not found.")

    clean_name = require_string(name, "name", min_len=2, max_len=100)
    clean_building = require_string(building, "building", min_len=1, max_len=80)
    clean_room = require_string(room, "room", min_len=1, max_len=40)
    clean_notes = require_string(notes or "", "notes", min_len=0, max_len=500)

    dup = find_lab_by_name(clean_name)
    if dup is not None and dup["_id"] != existing["_id"]:
        raise ValidationError("Another lab already uses this name.")

    try:
        updated = update_lab_fields(
            existing["_id"],
            {
                "name": clean_name,
                "building": clean_building,
                "room": clean_room,
                "notes": clean_notes,
            },
        )
    except DuplicateKeyError as exc:
        raise ValidationError("Another lab already uses this name.") from exc

    if updated is None:
        raise ValidationError("Lab not found.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="lab_updated",
        target=existing["lab_code"],
        ip=ip_address,
        outcome="success",
        details={"name": clean_name},
    )
    return updated


def delete_lab(
    lab_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> None:
    """Soft-delete a lab record so historical device/incident references remain intact."""
    existing = find_lab_by_id(lab_id)
    if existing is None:
        raise ValidationError("Lab not found.")

    update_lab_fields(
        existing["_id"],
        {"is_deleted": True, "deleted_at": datetime.now(timezone.utc)},
    )
    log_event(
        actor_id=actor_user.get("_id"),
        action="lab_deleted",
        target=existing["lab_code"],
        ip=ip_address,
        outcome="success",
    )
