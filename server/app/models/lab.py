"""MongoDB data access helpers for the labs collection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from bson import ObjectId
from pymongo import ASCENDING, ReturnDocument

from app.models.db import get_db


def _labs_col():
    return get_db()["labs"]


def list_labs(lab_codes: list[str] | None = None) -> list[dict[str, Any]]:
    """Return all non-deleted labs, optionally scoped to lab_codes."""
    query: dict[str, Any] = {"is_deleted": {"$ne": True}}
    if lab_codes is not None:
        query["lab_code"] = {"$in": lab_codes}
    return list(_labs_col().find(query).sort("name", ASCENDING))


def find_lab_by_id(lab_id: str | ObjectId) -> dict[str, Any] | None:
    """Find a non-deleted lab by ObjectId or hex string."""
    if isinstance(lab_id, ObjectId):
        obj_id = lab_id
    elif isinstance(lab_id, str) and ObjectId.is_valid(lab_id):
        obj_id = ObjectId(lab_id)
    else:
        return None
    return _labs_col().find_one({"_id": obj_id, "is_deleted": {"$ne": True}})


def find_lab_by_code(lab_code: str) -> dict[str, Any] | None:
    """Find a non-deleted lab by its unique lab_code."""
    return _labs_col().find_one({"lab_code": lab_code, "is_deleted": {"$ne": True}})


def find_lab_by_name(name: str) -> dict[str, Any] | None:
    """Find a non-deleted lab by exact name."""
    return _labs_col().find_one({"name": name, "is_deleted": {"$ne": True}})


def insert_lab(doc: dict[str, Any]) -> dict[str, Any]:
    """Insert a new lab document."""
    res = _labs_col().insert_one(doc)
    doc["_id"] = res.inserted_id
    return doc


def update_lab_fields(lab_id: str | ObjectId, updates: dict[str, Any]) -> dict[str, Any] | None:
    """Update fields on an existing lab document."""
    if isinstance(lab_id, str):
        if not ObjectId.is_valid(lab_id):
            return None
        lab_id = ObjectId(lab_id)
    updates_ts = {**updates, "updated_at": datetime.now(timezone.utc)}
    return _labs_col().find_one_and_update(
        {"_id": lab_id, "is_deleted": {"$ne": True}},
        {"$set": updates_ts},
        return_document=ReturnDocument.AFTER,
    )
