"""MongoDB data access and cryptographic helpers for user/platform API credentials.

Kept strictly separate from device authentication credentials (`devices` collection).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import os
import secrets
from typing import Any
from pymongo import DESCENDING, ReturnDocument
from pymongo.database import Database

from app.models.db import get_db

API_KEY_PREFIX = "SC_API_"


def _col(db: Database | None = None):
    target_db = db if db is not None else get_db()
    return target_db["api_credentials"]


def _get_pepper() -> str:
    return os.environ.get("API_KEY_PEPPER", "")


def generate_raw_api_key() -> str:
    """Generate a unique high-entropy API key formatted as SC_API_<32_hex_chars>."""
    return f"{API_KEY_PREFIX}{secrets.token_hex(16)}"


def hash_api_credential(raw_key: str) -> str:
    """Hash a raw API key using HMAC-SHA256 (with pepper if configured) or SHA-256."""
    pepper = _get_pepper()
    if pepper:
        return hmac.new(
            pepper.encode("utf-8"),
            raw_key.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_credential_hash(raw_key: str, stored_hash: str) -> bool:
    """Verify a raw API key against stored hash in constant time."""
    if not raw_key or not stored_hash:
        return False
    candidate = hash_api_credential(raw_key)
    return hmac.compare_digest(candidate, stored_hash)


def create_api_credential(
    *,
    user_id: str,
    label: str = "Default API Key",
    scopes: list[str] | None = None,
    created_by: str | None = None,
    db: Database | None = None,
) -> tuple[dict[str, Any], str]:
    """Create a new API credential, storing only its hash and returning (doc, raw_key)."""
    raw_key = generate_raw_api_key()
    now = datetime.now(timezone.utc)
    cred_id = f"CRED-{secrets.token_hex(6).upper()}"
    doc: dict[str, Any] = {
        "credential_id": cred_id,
        "user_id": str(user_id).strip().upper(),
        "label": str(label or "API Key").strip()[:80],
        "key_prefix": raw_key[:15],
        "key_hash": hash_api_credential(raw_key),
        "scopes": list(scopes or []),
        "is_active": True,
        "created_at": now,
        "created_by": str(created_by) if created_by else None,
        "revoked_at": None,
        "revoked_by": None,
        "last_used_at": None,
    }
    res = _col(db).insert_one(doc)
    doc["_id"] = res.inserted_id
    safe_doc = {k: v for k, v in doc.items() if k != "key_hash"}
    return safe_doc, raw_key


def list_api_credentials(
    *,
    user_id: str | None = None,
    include_revoked: bool = True,
    db: Database | None = None,
) -> list[dict[str, Any]]:
    """List API credentials (excluding key_hash), newest first."""
    query: dict[str, Any] = {}
    if user_id:
        query["user_id"] = str(user_id).strip().upper()
    if not include_revoked:
        query["is_active"] = True
        query["revoked_at"] = None
    cursor = _col(db).find(query, {"key_hash": 0}).sort("created_at", DESCENDING)
    return list(cursor)


def find_api_credential_by_id(
    credential_id: str,
    *,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Find an API credential by credential_id (excluding key_hash)."""
    return _col(db).find_one({"credential_id": credential_id.strip().upper()}, {"key_hash": 0})


def find_active_api_credential_by_raw_key(
    raw_key: str,
    *,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Look up an active, non-revoked credential matching raw_key in constant time."""
    clean_key = str(raw_key or "").strip()
    if not clean_key or not clean_key.startswith(API_KEY_PREFIX):
        return None
    key_hash = hash_api_credential(clean_key)
    doc = _col(db).find_one(
        {"key_hash": key_hash, "is_active": True, "revoked_at": None}
    )
    if doc is None:
        return None
    if not verify_api_credential_hash(clean_key, str(doc.get("key_hash", ""))):
        return None
    doc.pop("key_hash", None)
    return doc


def revoke_api_credential(
    credential_id: str,
    *,
    revoked_by: str | None = None,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Immediately revoke an API credential and record revocation timestamp."""
    now = datetime.now(timezone.utc)
    doc = _col(db).find_one_and_update(
        {"credential_id": credential_id.strip().upper(), "is_active": True},
        {
            "$set": {
                "is_active": False,
                "revoked_at": now,
                "revoked_by": str(revoked_by) if revoked_by else None,
            }
        },
        projection={"key_hash": 0},
        return_document=ReturnDocument.AFTER,
    )
    return doc


def regenerate_api_credential(
    credential_id: str,
    *,
    actor_id: str | None = None,
    db: Database | None = None,
) -> tuple[dict[str, Any], str] | None:
    """Revoke an existing credential and issue a replacement SC_API_... credential."""
    existing = find_api_credential_by_id(credential_id, db=db)
    if existing is None:
        return None
    if existing.get("is_active"):
        revoke_api_credential(credential_id, revoked_by=actor_id, db=db)
    return create_api_credential(
        user_id=existing["user_id"],
        label=existing.get("label", "Regenerated API Key"),
        scopes=existing.get("scopes") or [],
        created_by=actor_id,
        db=db,
    )


def touch_api_credential_usage(credential_id: str, *, db: Database | None = None) -> None:
    """Update last_used_at timestamp for an API credential."""
    _col(db).update_one(
        {"credential_id": credential_id},
        {"$set": {"last_used_at": datetime.now(timezone.utc)}},
    )
