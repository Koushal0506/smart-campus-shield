"""MongoDB data access helpers for the users collection."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any
from bson import ObjectId
from pymongo import ASCENDING, ReturnDocument
from pymongo.database import Database

from app.models.db import get_db

_USER_ID_PATTERN = re.compile(r"^SCU-(\d+)$", re.IGNORECASE)


def _users_col(db: Database | None = None):
    target_db = db if db is not None else get_db()
    return target_db["users"]


def _counter_col(db: Database | None = None):
    target_db = db if db is not None else get_db()
    return target_db["user_id_counter"]


def format_user_id(seq: int) -> str:
    """Format an integer sequence number as SCU-0001."""
    return f"SCU-{int(seq):04d}"


def _max_existing_user_seq(db: Database | None = None) -> int:
    """Return the highest numeric SCU-XXXX suffix currently stored in users."""
    max_seq = 0
    for doc in _users_col(db).find({"user_id": {"$type": "string"}}, {"user_id": 1}):
        match = _USER_ID_PATTERN.match(str(doc.get("user_id") or "").strip())
        if match:
            val = int(match.group(1))
            if val > max_seq:
                max_seq = val
    return max_seq


def ensure_user_id_counter(min_seq: int = 0, db: Database | None = None) -> int:
    """Ensure user_id_counter is at least max(existing SCU seq, min_seq)."""
    target_min = max(int(min_seq), _max_existing_user_seq(db))
    doc = _counter_col(db).find_one_and_update(
        {"_id": "user_id"},
        {"$max": {"seq": target_min}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(doc.get("seq", target_min))


def next_user_id(db: Database | None = None) -> str:
    """Atomically allocate and return the next unique SCU-XXXX User ID."""
    # Ensure counter never lags behind existing documents on fresh/migrated DBs.
    existing = _counter_col(db).find_one({"_id": "user_id"})
    if existing is None:
        ensure_user_id_counter(min_seq=0, db=db)

    doc = _counter_col(db).find_one_and_update(
        {"_id": "user_id"},
        {"$inc": {"seq": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return format_user_id(int(doc["seq"]))


def find_user_by_email(email: str, *, include_deleted: bool = False) -> dict[str, Any] | None:
    """Find a user document by normalized lowercase email."""
    query: dict[str, Any] = {"email": email.strip().lower()}
    if not include_deleted:
        query["is_deleted"] = {"$ne": True}
    return _users_col().find_one(query)


def find_user_by_user_id(user_id: str, *, include_deleted: bool = False) -> dict[str, Any] | None:
    """Find a user document by its SCU-XXXX user_id."""
    query: dict[str, Any] = {"user_id": user_id.strip().upper()}
    if not include_deleted:
        query["is_deleted"] = {"$ne": True}
    return _users_col().find_one(query)


def find_user_by_name_ci(name: str, *, include_deleted: bool = False) -> dict[str, Any] | None:
    """Find a user document by case-insensitive exact full name."""
    cleaned = name.strip()
    if not cleaned:
        return None
    query: dict[str, Any] = {"name": {"$regex": f"^{re.escape(cleaned)}$", "$options": "i"}}
    if not include_deleted:
        query["is_deleted"] = {"$ne": True}
    return _users_col().find_one(query)


def find_user_by_id(user_id: str | ObjectId, *, include_deleted: bool = False) -> dict[str, Any] | None:
    """Find a user document by ObjectId or valid ObjectId hex string."""
    if isinstance(user_id, ObjectId):
        obj_id = user_id
    elif isinstance(user_id, str) and ObjectId.is_valid(user_id):
        obj_id = ObjectId(user_id)
    else:
        return None
    query: dict[str, Any] = {"_id": obj_id}
    if not include_deleted:
        query["is_deleted"] = {"$ne": True}
    return _users_col().find_one(query)


def insert_user(doc: dict[str, Any]) -> dict[str, Any]:
    """Insert a new user document and return it with _id populated."""
    result = _users_col().insert_one(doc)
    doc["_id"] = result.inserted_id
    return doc


def update_user_fields(user_id: str | ObjectId, updates: dict[str, Any]) -> dict[str, Any] | None:
    """Update fields on an existing user document and return the updated document."""
    if isinstance(user_id, str):
        if not ObjectId.is_valid(user_id):
            return None
        user_id = ObjectId(user_id)
    updates_with_ts = {**updates, "updated_at": datetime.now(timezone.utc)}
    return _users_col().find_one_and_update(
        {"_id": user_id},
        {"$set": updates_with_ts},
        return_document=ReturnDocument.AFTER,
    )


def soft_delete_user(
    user_id: str | ObjectId,
    *,
    deleted_by: str | ObjectId | None = None,
) -> dict[str, Any] | None:
    """Soft-delete a user so their SCU-XXXX user_id is never reused."""
    if isinstance(user_id, str):
        if not ObjectId.is_valid(user_id):
            return None
        user_id = ObjectId(user_id)
    now = datetime.now(timezone.utc)
    return _users_col().find_one_and_update(
        {"_id": user_id, "is_deleted": {"$ne": True}},
        {
            "$set": {
                "is_deleted": True,
                "is_active": False,
                "deleted_at": now,
                "deleted_by": str(deleted_by) if deleted_by else None,
                "updated_at": now,
            }
        },
        return_document=ReturnDocument.AFTER,
    )


def list_all_users(
    *,
    search: str = "",
    role: str = "",
    status: str = "",
    include_deleted: bool = False,
) -> list[dict[str, Any]]:
    """Return user documents matching optional filters, excluding password_hash."""
    query: dict[str, Any] = {}
    if not include_deleted:
        query["is_deleted"] = {"$ne": True}
    if role and role.strip():
        query["role"] = role.strip()
    if status == "active":
        query["is_active"] = True
    elif status == "inactive":
        query["is_active"] = False
    if search and search.strip():
        pattern = re.escape(search.strip())
        query["$or"] = [
            {"user_id": {"$regex": pattern, "$options": "i"}},
            {"name": {"$regex": pattern, "$options": "i"}},
            {"email": {"$regex": pattern, "$options": "i"}},
        ]

    cursor = _users_col().find(query, {"password_hash": 0}).sort(
        [("user_id", ASCENDING), ("email", ASCENDING)]
    )
    return list(cursor)


def count_users_by_role(role: str) -> int:
    """Return the count of non-deleted users holding the specified role."""
    return _users_col().count_documents({"role": role, "is_deleted": {"$ne": True}})
