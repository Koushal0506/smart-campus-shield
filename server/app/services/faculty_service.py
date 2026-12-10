"""Faculty and Subject master record management with validation and audit logging."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from bson import ObjectId
from pymongo import ASCENDING, ReturnDocument
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.models.db import get_db
from app.models.user import find_user_by_id
from app.security.validators import ValidationError, require_string, validate_choice, validate_email
from app.services.audit_service import log_event

SUBJECT_TYPES: tuple[str, ...] = ("theory", "practical", "both")


def list_faculty(*, active_only: bool = False, db: Database | None = None) -> list[dict[str, Any]]:
    """Return faculty records sorted by name."""
    target_db = db if db is not None else get_db()
    query: dict[str, Any] = {"is_active": True} if active_only else {}
    return list(target_db["faculty"].find(query).sort("name", ASCENDING))


def get_faculty_by_id(faculty_id: str | ObjectId, db: Database | None = None) -> dict[str, Any] | None:
    """Find a faculty record by ObjectId or hex string."""
    target_db = db if db is not None else get_db()
    if isinstance(faculty_id, ObjectId):
        oid = faculty_id
    elif isinstance(faculty_id, str) and ObjectId.is_valid(faculty_id):
        oid = ObjectId(faculty_id)
    else:
        return None
    return target_db["faculty"].find_one({"_id": oid})


def create_faculty(
    *,
    name: Any,
    email: Any,
    department: Any,
    user_id: Any = None,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Create a faculty master record with unique email and optional linked user."""
    target_db = db if db is not None else get_db()
    clean_name = require_string(name, "name", min_len=2, max_len=120)
    clean_email = validate_email(email, "email")
    clean_dept = require_string(department, "department", min_len=2, max_len=80)

    linked_user_oid: ObjectId | None = None
    if isinstance(user_id, str) and user_id.strip():
        user_doc = find_user_by_id(user_id.strip())
        if user_doc is None or user_doc.get("role") != "faculty":
            raise ValidationError("Linked user account must exist and have role 'faculty'.")
        linked_user_oid = user_doc["_id"]

    now = datetime.now(timezone.utc)
    doc = {
        "name": clean_name,
        "email": clean_email,
        "department": clean_dept,
        "user_id": linked_user_oid,
        "is_active": True,
        "created_at": now,
        "updated_at": now,
    }
    try:
        res = target_db["faculty"].insert_one(doc)
        doc["_id"] = res.inserted_id
    except DuplicateKeyError as exc:
        raise ValidationError("A faculty record with this email already exists.") from exc

    log_event(
        actor_id=actor_user.get("_id"),
        action="faculty_created",
        target=clean_email,
        ip=ip_address,
        outcome="success",
        details={"department": clean_dept},
    )
    return doc


def update_faculty(
    faculty_id: str,
    *,
    name: Any,
    email: Any,
    department: Any,
    is_active: bool,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Update faculty metadata and active status."""
    target_db = db if db is not None else get_db()
    existing = get_faculty_by_id(faculty_id, db=target_db)
    if existing is None:
        raise ValidationError("Faculty record not found.")

    clean_name = require_string(name, "name", min_len=2, max_len=120)
    clean_email = validate_email(email, "email")
    clean_dept = require_string(department, "department", min_len=2, max_len=80)

    try:
        updated = target_db["faculty"].find_one_and_update(
            {"_id": existing["_id"]},
            {
                "$set": {
                    "name": clean_name,
                    "email": clean_email,
                    "department": clean_dept,
                    "is_active": bool(is_active),
                    "updated_at": datetime.now(timezone.utc),
                }
            },
            return_document=ReturnDocument.AFTER,
        )
    except DuplicateKeyError as exc:
        raise ValidationError("Another faculty record already uses this email.") from exc

    log_event(
        actor_id=actor_user.get("_id"),
        action="faculty_updated",
        target=clean_email,
        ip=ip_address,
        outcome="success",
        details={"is_active": bool(is_active)},
    )
    return updated


def list_subjects(db: Database | None = None) -> list[dict[str, Any]]:
    """Return all subjects sorted by code."""
    target_db = db if db is not None else get_db()
    return list(target_db["subjects"].find({}).sort("code", ASCENDING))


def create_subject(
    *,
    code: Any,
    name: Any,
    subject_type: Any,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Create a subject master record (theory | practical | both)."""
    target_db = db if db is not None else get_db()
    clean_code = require_string(code, "code", min_len=2, max_len=24).upper()
    clean_name = require_string(name, "name", min_len=2, max_len=120)
    clean_type = validate_choice(subject_type, SUBJECT_TYPES, "subject_type")

    now = datetime.now(timezone.utc)
    doc = {
        "code": clean_code,
        "name": clean_name,
        "subject_type": clean_type,
        "created_at": now,
        "updated_at": now,
    }
    try:
        res = target_db["subjects"].insert_one(doc)
        doc["_id"] = res.inserted_id
    except DuplicateKeyError as exc:
        raise ValidationError("A subject with this code already exists.") from exc

    log_event(
        actor_id=actor_user.get("_id"),
        action="subject_created",
        target=clean_code,
        ip=ip_address,
        outcome="success",
        details={"subject_type": clean_type},
    )
    return doc
