"""MongoDB data access helpers for the users collection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from bson import ObjectId
from pymongo import ASCENDING, ReturnDocument

from app.models.db import get_db


def _users_col():
    return get_db()["users"]


def find_user_by_email(email: str) -> dict[str, Any] | None:
    """Find a user document by normalized lowercase email."""
    return _users_col().find_one({"email": email.strip().lower()})


def find_user_by_id(user_id: str | ObjectId) -> dict[str, Any] | None:
    """Find a user document by ObjectId or valid ObjectId hex string."""
    if isinstance(user_id, ObjectId):
        obj_id = user_id
    elif isinstance(user_id, str) and ObjectId.is_valid(user_id):
        obj_id = ObjectId(user_id)
    else:
        return None
    return _users_col().find_one({"_id": obj_id})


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


def list_all_users() -> list[dict[str, Any]]:
    """Return all user documents sorted by email, excluding password_hash."""
    cursor = _users_col().find({}, {"password_hash": 0}).sort("email", ASCENDING)
    return list(cursor)


def count_users_by_role(role: str) -> int:
    """Return the count of users holding the specified role."""
    return _users_col().count_documents({"role": role})
