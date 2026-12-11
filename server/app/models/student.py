"""MongoDB data access helpers for student_registrations and enrollment_credentials."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
import secrets
from typing import Any
from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.database import Database

from app.models.api_credential import hash_api_credential, verify_api_credential_hash
from app.models.db import get_db

ENROLL_TOKEN_PREFIX = "SC_ENROLL_"


def _students_col(db: Database | None = None):
    return (db if db is not None else get_db())["student_registrations"]


def _enroll_col(db: Database | None = None):
    return (db if db is not None else get_db())["enrollment_credentials"]


def insert_student_registration(doc: dict[str, Any], *, db: Database | None = None) -> dict[str, Any]:
    """Insert a new student registration document and return it with _id."""
    res = _students_col(db).insert_one(doc)
    doc["_id"] = res.inserted_id
    return doc


def find_student_by_user_id(user_id: str, *, db: Database | None = None) -> dict[str, Any] | None:
    """Find a student registration by SCU-XXXX user_id."""
    return _students_col(db).find_one({"user_id": user_id.strip().upper()})


def find_student_by_enrollment(enrollment_number: str, *, db: Database | None = None) -> dict[str, Any] | None:
    """Find a student registration by normalized uppercase enrollment number."""
    return _students_col(db).find_one({"enrollment_number": enrollment_number.strip().upper()})


def find_student_by_email(email: str, *, db: Database | None = None) -> dict[str, Any] | None:
    """Find a student registration by normalized lowercase email."""
    return _students_col(db).find_one({"email": email.strip().lower()})


def update_student_fields(
    user_id: str,
    updates: dict[str, Any],
    *,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Update fields on a student registration document."""
    updates_ts = {**updates, "updated_at": datetime.now(timezone.utc)}
    return _students_col(db).find_one_and_update(
        {"user_id": user_id.strip().upper()},
        {"$set": updates_ts},
        return_document=ReturnDocument.AFTER,
    )


def add_device_to_student(
    user_id: str,
    device_id: str,
    *,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Link an enrolled device_id to the student record and mark enrollment_status='enrolled'."""
    now = datetime.now(timezone.utc)
    return _students_col(db).find_one_and_update(
        {"user_id": user_id.strip().upper()},
        {
            "$addToSet": {"device_ids": device_id},
            "$set": {"enrollment_status": "enrolled", "updated_at": now},
        },
        return_document=ReturnDocument.AFTER,
    )


def list_students(
    *,
    search: str = "",
    branch: str = "",
    section: str = "",
    os_platform: str = "",
    status: str = "",
    db: Database | None = None,
) -> list[dict[str, Any]]:
    """List student registrations with optional search and filters."""
    query: dict[str, Any] = {}
    if branch and branch.strip():
        query["branch"] = branch.strip().upper()
    if section and section.strip():
        query["section"] = section.strip().upper()
    if os_platform and os_platform.strip():
        query["os_platform"] = os_platform.strip().lower()
    if status == "active":
        query["is_active"] = True
    elif status == "inactive":
        query["is_active"] = False
    if search and search.strip():
        pat = re.escape(search.strip())
        query["$or"] = [
            {"user_id": {"$regex": pat, "$options": "i"}},
            {"full_name": {"$regex": pat, "$options": "i"}},
            {"enrollment_number": {"$regex": pat, "$options": "i"}},
            {"email": {"$regex": pat, "$options": "i"}},
        ]
    return list(_students_col(db).find(query).sort("created_at", DESCENDING))


def get_student_analytics(*, db: Database | None = None) -> dict[str, Any]:
    """Return real MongoDB aggregations for student registrations and OS statistics."""
    col = _students_col(db)
    total = col.count_documents({})
    active = col.count_documents({"is_active": True})
    enrolled = col.count_documents({"enrollment_status": "enrolled"})
    verified = col.count_documents({"verification_status": "verified"})

    os_stats = {
        row["_id"] or "unknown": int(row["count"])
        for row in col.aggregate([{"$group": {"_id": "$os_platform", "count": {"$sum": 1}}}])
    }
    branch_stats = {
        row["_id"] or "unassigned": int(row["count"])
        for row in col.aggregate([{"$group": {"_id": "$branch", "count": {"$sum": 1}}}])
    }
    return {
        "total_students": int(total),
        "active_students": int(active),
        "enrolled_students": int(enrolled),
        "verified_students": int(verified),
        "os_stats": os_stats,
        "branch_stats": branch_stats,
    }


# ---------------------------------------------------------------------------
# Enrollment Credentials (SC_ENROLL_*)
# ---------------------------------------------------------------------------


def generate_enrollment_token() -> str:
    """Generate a high-entropy SC_ENROLL_<32_hex_chars> credential."""
    return f"{ENROLL_TOKEN_PREFIX}{secrets.token_hex(16)}"


def create_enrollment_credential(
    *,
    user_id: str,
    ttl_hours: int = 24,
    max_uses: int = 3,
    created_by: str | None = None,
    token_scope: str = "student",
    lab_code: str = "",
    branch: str = "",
    section: str = "",
    db: Database | None = None,
) -> tuple[dict[str, Any], str]:
    """Create a time-limited, hash-stored enrollment credential and return (doc, raw_token)."""
    raw_token = generate_enrollment_token()
    now = datetime.now(timezone.utc)
    cred_id = f"ENR-{secrets.token_hex(6).upper()}"
    doc: dict[str, Any] = {
        "credential_id": cred_id,
        "user_id": user_id.strip().upper() if user_id else "",
        "token_scope": token_scope,
        "lab_code": lab_code.strip().upper() if lab_code else "",
        "branch": branch.strip().upper() if branch else "",
        "section": section.strip().upper() if section else "",
        "key_prefix": raw_token[:16],
        "key_hash": hash_api_credential(raw_token),
        "max_uses": max(1, int(max_uses)),
        "used_count": 0,
        "is_active": True,
        "expires_at": now + timedelta(hours=max(1, int(ttl_hours))),
        "created_at": now,
        "created_by": created_by,
        "revoked_at": None,
        "revoked_by": None,
        "last_used_at": None,
    }
    res = _enroll_col(db).insert_one(doc)
    doc["_id"] = res.inserted_id
    safe_doc = {k: v for k, v in doc.items() if k != "key_hash"}
    return safe_doc, raw_token


def verify_and_consume_enrollment_credential(
    raw_token: str,
    *,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Verify an SC_ENROLL_* token (hash, expiry, active, usage cap) and atomically consume 1 use."""
    clean_token = str(raw_token or "").strip()
    if not clean_token or not clean_token.startswith(ENROLL_TOKEN_PREFIX):
        return None
    key_hash = hash_api_credential(clean_token)
    now = datetime.now(timezone.utc)
    col = _enroll_col(db)
    candidate = col.find_one({"key_hash": key_hash})
    if candidate is None:
        return None
    if not verify_api_credential_hash(clean_token, str(candidate.get("key_hash", ""))):
        return None

    updated = col.find_one_and_update(
        {
            "_id": candidate["_id"],
            "is_active": True,
            "revoked_at": None,
            "expires_at": {"$gt": now},
            "$expr": {"$lt": ["$used_count", "$max_uses"]},
        },
        {
            "$inc": {"used_count": 1},
            "$set": {"last_used_at": now},
        },
        return_document=ReturnDocument.AFTER,
    )
    if updated is None:
        return None

    if int(updated.get("used_count", 0)) >= int(updated.get("max_uses", 1)):
        col.update_one({"_id": updated["_id"]}, {"$set": {"is_active": False}})
        updated["is_active"] = False

    updated.pop("key_hash", None)
    return updated


def revoke_enrollment_credential(
    credential_id: str,
    *,
    revoked_by: str | None = None,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Immediately revoke an enrollment credential and record revocation timestamp."""
    now = datetime.now(timezone.utc)
    return _enroll_col(db).find_one_and_update(
        {"credential_id": credential_id.strip().upper(), "is_active": True},
        {
            "$set": {
                "is_active": False,
                "revoked_at": now,
                "revoked_by": revoked_by,
            }
        },
        projection={"key_hash": 0},
        return_document=ReturnDocument.AFTER,
    )


def list_enrollment_credentials(
    *,
    user_id: str | None = None,
    db: Database | None = None,
) -> list[dict[str, Any]]:
    """List enrollment credentials (excluding key_hash), newest first."""
    query: dict[str, Any] = {}
    if user_id:
        query["user_id"] = user_id.strip().upper()
    return list(_enroll_col(db).find(query, {"key_hash": 0}).sort("created_at", DESCENDING))
