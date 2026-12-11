"""User management, Argon2id password hashing, policy validation, and auth service."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets
import string
from typing import Any
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from flask import current_app
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.models.db import get_db
from app.models.user import (
    count_users_by_role,
    ensure_user_id_counter,
    find_user_by_email,
    find_user_by_id,
    find_user_by_name_ci,
    find_user_by_user_id,
    insert_user,
    list_all_users,
    next_user_id,
    soft_delete_user,
    update_user_fields,
)
from app.security.permissions import VALID_ROLES, normalize_role
from app.security.validators import ValidationError, require_string, validate_choice, validate_email
from app.services.audit_service import log_event

_PH = PasswordHasher()
# Precomputed dummy hash equalizes verification timing when an email does not exist.
_DUMMY_HASH = _PH.hash("DummyTimingEqualization!2026")

_COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "password1234",
        "password123!",
        "admin123456!",
        "welcome1234!",
        "qwerty12345!",
        "letmein1234!",
        "campusshield1!",
        "123456789012",
        "abc123456789!",
        "changeme1234!",
    }
)


class AuthError(Exception):
    """Raised on authentication failures."""


def validate_password_policy(password: Any, *, email: str = "", name: str = "") -> str:
    """Enforce minimum 12 chars, complexity, and disallow common/identity passwords."""
    pw = require_string(password, "password", min_len=12, max_len=128, strip=False)
    has_upper = any(c.isupper() for c in pw)
    has_lower = any(c.islower() for c in pw)
    has_digit = any(c.isdigit() for c in pw)
    has_symbol = any(not c.isalnum() and not c.isspace() for c in pw)

    if not (has_upper and has_lower and has_digit and has_symbol):
        raise ValidationError(
            "Password must include uppercase, lowercase, digit, and symbol characters."
        )

    lowered = pw.lower()
    if lowered in _COMMON_PASSWORDS:
        raise ValidationError("Password is too common. Choose a stronger password.")
    if email and lowered == email.strip().lower():
        raise ValidationError("Password must not match your email address.")
    if name and lowered == name.strip().lower():
        raise ValidationError("Password must not match your name.")
    return pw


def get_user_by_id(user_id: str) -> dict[str, Any] | None:
    """Retrieve a user without exposing password_hash."""
    user = find_user_by_id(user_id)
    if user:
        user.pop("password_hash", None)
    return user


def list_users(
    *,
    search: str = "",
    role: str = "",
    status: str = "",
) -> list[dict[str, Any]]:
    """Return non-deleted users matching optional filters without password hashes."""
    return list_all_users(search=search, role=role, status=status)


def has_super_admin() -> bool:
    """Return True if at least one super_admin user exists."""
    return count_users_by_role("super_admin") > 0


def create_user(
    *,
    email: Any,
    name: Any,
    role: Any,
    password: Any,
    user_id: str | None = None,
    assigned_labs: list[str] | None = None,
    must_change_password: bool = False,
    actor_user: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Validate and create a new user with an Argon2id password hash and SCU-XXXX ID."""
    clean_email = validate_email(email)
    clean_name = require_string(name, "name", min_len=2, max_len=120)
    normalized_role = normalize_role(role)
    clean_role = validate_choice(normalized_role, VALID_ROLES, "role")

    if actor_user is not None:
        if actor_user.get("role") == "college_admin" and clean_role == "super_admin":
            raise PermissionError("College Admin cannot create Super Admin accounts.")

    clean_password = validate_password_policy(password, email=clean_email, name=clean_name)
    assigned_user_id = user_id.strip().upper() if isinstance(user_id, str) and user_id.strip() else next_user_id()
    now = datetime.now(timezone.utc)
    doc = {
        "user_id": assigned_user_id,
        "email": clean_email,
        "name": clean_name,
        "role": clean_role,
        "password_hash": _PH.hash(clean_password),
        "assigned_labs": assigned_labs or [],
        "is_active": True,
        "is_deleted": False,
        "failed_login_count": 0,
        "locked_until": None,
        "last_login_at": None,
        "last_activity_at": None,
        "must_change_password": bool(must_change_password),
        "created_at": now,
        "updated_at": now,
    }

    try:
        created = insert_user(doc)
    except DuplicateKeyError as exc:
        err_text = str(exc)
        if "uniq_users_user_id" in err_text or "user_id" in err_text:
            raise ValidationError("A user with this User ID already exists.") from exc
        if "uniq_users_username" in err_text or "username" in err_text:
            raise ValidationError("A user with this username already exists.") from exc
        raise ValidationError("A user with this email already exists.") from exc

    log_event(
        actor_id=actor_user.get("_id") if actor_user else None,
        action="user_created",
        target=clean_email,
        ip=ip_address,
        outcome="success",
        details={"role": clean_role, "user_id": assigned_user_id},
    )
    created.pop("password_hash", None)
    return created


def authenticate_user(
    email: Any,
    password: Any,
    *,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Authenticate a user by email and password, enforcing lockout and timing parity."""
    clean_email = validate_email(email)
    raw_password = require_string(password, "password", min_len=1, max_len=128, strip=False)

    user = find_user_by_email(clean_email)
    now = datetime.now(timezone.utc)

    if user is None:
        # Equalize response timing with a dummy Argon2id check; never reveal user non-existence.
        try:
            _PH.verify(_DUMMY_HASH, raw_password)
        except VerifyMismatchError:
            pass
        log_event(
            actor_id=None,
            action="login_failed",
            target=clean_email,
            ip=ip_address,
            outcome="failure",
            details={"reason": "invalid_credentials"},
        )
        raise AuthError("Invalid email or password.")

    locked_until = user.get("locked_until")
    if locked_until is not None:
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            log_event(
                actor_id=user["_id"],
                action="login_blocked_locked",
                target=clean_email,
                ip=ip_address,
                outcome="failure",
            )
            raise AuthError("Invalid email or password.")

    if not user.get("is_active", False):
        log_event(
            actor_id=user["_id"],
            action="login_failed_inactive",
            target=clean_email,
            ip=ip_address,
            outcome="failure",
        )
        raise AuthError("Invalid email or password.")

    stored_hash = user.get("password_hash", "")
    try:
        _PH.verify(stored_hash, raw_password)
    except (VerifyMismatchError, InvalidHashError):
        max_attempts = int(current_app.config.get("AUTH_MAX_FAILED_ATTEMPTS", 5))
        lock_minutes = int(current_app.config.get("AUTH_LOCKOUT_MINUTES", 15))
        new_count = int(user.get("failed_login_count", 0)) + 1
        updates: dict[str, Any] = {"failed_login_count": new_count}
        if new_count >= max_attempts:
            updates["locked_until"] = now + timedelta(minutes=lock_minutes)
            log_event(
                actor_id=user["_id"],
                action="account_locked",
                target=clean_email,
                ip=ip_address,
                outcome="locked",
                details={"failed_login_count": new_count, "lock_minutes": lock_minutes},
            )
        else:
            log_event(
                actor_id=user["_id"],
                action="login_failed",
                target=clean_email,
                ip=ip_address,
                outcome="failure",
                details={"failed_login_count": new_count},
            )
        update_user_fields(user["_id"], updates)
        raise AuthError("Invalid email or password.")

    # Successful authentication: reset lockout counters and rehash if Argon2 parameters changed.
    success_updates: dict[str, Any] = {
        "failed_login_count": 0,
        "locked_until": None,
        "last_login_at": now,
        "last_activity_at": now,
    }
    if _PH.check_needs_rehash(stored_hash):
        success_updates["password_hash"] = _PH.hash(raw_password)

    updated = update_user_fields(user["_id"], success_updates) or user
    log_event(
        actor_id=updated["_id"],
        action="login_success",
        target=clean_email,
        ip=ip_address,
        outcome="success",
    )
    updated.pop("password_hash", None)
    return updated


def change_password(
    user_id: str,
    current_password: Any,
    new_password: Any,
    *,
    ip_address: str | None = None,
) -> None:
    """Verify current password, enforce policy on new password, and update hash."""
    user = find_user_by_id(user_id)
    if user is None:
        raise AuthError("User not found.")

    raw_current = require_string(current_password, "current_password", min_len=1, max_len=128, strip=False)
    try:
        _PH.verify(user.get("password_hash", ""), raw_current)
    except (VerifyMismatchError, InvalidHashError) as exc:
        raise AuthError("Current password is incorrect.") from exc

    clean_new = validate_password_policy(
        new_password, email=user.get("email", ""), name=user.get("name", "")
    )
    update_user_fields(
        user["_id"],
        {
            "password_hash": _PH.hash(clean_new),
            "must_change_password": False,
        },
    )
    log_event(
        actor_id=user["_id"],
        action="password_changed",
        target=user.get("email"),
        ip=ip_address,
        outcome="success",
    )


def update_user_admin(
    target_user_id: str,
    *,
    name: Any | None = None,
    email: Any | None = None,
    role: Any | None = None,
    is_active: bool | None = None,
    force_password_reset: bool = False,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Update profile, role, active status, or password-reset flag with privilege boundaries."""
    target = find_user_by_id(target_user_id)
    if target is None:
        raise ValidationError("Target user not found.")

    actor_role = actor_user.get("role")
    if actor_role == "college_admin" and target.get("role") == "super_admin":
        raise PermissionError("College Admin cannot modify Super Admin accounts.")

    updates: dict[str, Any] = {}
    if name is not None and str(name).strip():
        updates["name"] = require_string(name, "name", min_len=2, max_len=120)

    if email is not None and str(email).strip():
        clean_email = validate_email(email)
        if clean_email != target.get("email"):
            updates["email"] = clean_email

    if role is not None:
        clean_role = validate_choice(normalize_role(role), VALID_ROLES, "role")
        if actor_role == "college_admin" and clean_role == "super_admin":
            raise PermissionError("College Admin cannot promote accounts to Super Admin.")
        if target.get("role") == "super_admin" and clean_role != "super_admin":
            if count_users_by_role("super_admin") <= 1:
                raise ValidationError("Cannot demote the last active Super Admin.")
        updates["role"] = clean_role

    if is_active is not None:
        if not is_active and target.get("role") == "super_admin":
            if count_users_by_role("super_admin") <= 1:
                raise ValidationError("Cannot deactivate the last Super Admin.")
        updates["is_active"] = bool(is_active)

    if force_password_reset:
        updates["must_change_password"] = True

    try:
        updated = update_user_fields(target["_id"], updates)
    except DuplicateKeyError as exc:
        raise ValidationError("A user with this email already exists.") from exc
    if updated is None:
        raise ValidationError("Failed to update user.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="user_updated",
        target=updated.get("email"),
        ip=ip_address,
        outcome="success",
        details={
            "user_id": updated.get("user_id"),
            "role_changed": "role" in updates,
            "is_active": updates.get("is_active"),
            "force_password_reset": force_password_reset,
        },
    )
    updated.pop("password_hash", None)
    return updated


def delete_user_admin(
    target_user_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Soft-delete a user account, preserving User ID history and audit logs."""
    target = find_user_by_id(target_user_id)
    if target is None:
        raise ValidationError("Target user not found.")

    if str(target["_id"]) == str(actor_user.get("_id")):
        raise ValidationError("You cannot delete your own account.")

    actor_role = actor_user.get("role")
    if actor_role == "college_admin" and target.get("role") == "super_admin":
        raise PermissionError("College Admin cannot delete Super Admin accounts.")

    if target.get("role") == "super_admin" and count_users_by_role("super_admin") <= 1:
        raise ValidationError("Cannot delete the last Super Admin account.")

    deleted = soft_delete_user(target["_id"], deleted_by=actor_user.get("_id"))
    if deleted is None:
        raise ValidationError("Failed to delete user.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="user_deleted",
        target=target.get("email"),
        ip=ip_address,
        outcome="success",
        details={"user_id": target.get("user_id"), "role": target.get("role")},
    )
    deleted.pop("password_hash", None)
    return deleted


INITIAL_USERS_SPEC: tuple[dict[str, str], ...] = (
    {"user_id": "SCU-0001", "name": "Koushal Fand", "default_role": "super_admin"},
    {"user_id": "SCU-0002", "name": "Krishnapal Singh Pawar", "default_role": "user"},
    {"user_id": "SCU-0003", "name": "Palak Soni", "default_role": "user"},
    {"user_id": "SCU-0004", "name": "Krish Makhija", "default_role": "user"},
    {"user_id": "SCU-0005", "name": "Parth Sonare", "default_role": "user"},
    {"user_id": "SCU-0006", "name": "Yashika Gothwal", "default_role": "user"},
)


def _generate_one_time_password(length: int = 16) -> str:
    """Generate a unique per-user high-entropy one-time setup password."""
    uppers = string.ascii_uppercase
    lowers = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*-_=+"
    all_chars = uppers + lowers + digits + symbols
    chars = [
        secrets.choice(uppers),
        secrets.choice(lowers),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    chars.extend(secrets.choice(all_chars) for _ in range(max(12, length) - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def initialize_initial_users(
    *,
    role_overrides: dict[str, str] | None = None,
    email_overrides: dict[str, str] | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Idempotently initialize the six required SCU-0001..SCU-0006 accounts.

    - Preserves existing credentials (password_hash, email, role) on repeated runs.
    - Assigns exact SCU-0001..SCU-0006 User IDs without creating duplicates.
    - Generates unique per-user one-time passwords (with must_change_password=True)
      for newly created accounts rather than shared default passwords.
    - Sets user_id_counter so the next created user receives SCU-0007.
    """
    target_db = db if db is not None else get_db()
    roles_map = role_overrides or {}
    emails_map = email_overrides or {}

    created_accounts: list[dict[str, str]] = []
    preserved_accounts: list[dict[str, str]] = []

    for spec in INITIAL_USERS_SPEC:
        uid = spec["user_id"]
        full_name = spec["name"]
        requested_role = roles_map.get(uid) or spec["default_role"]
        clean_role = validate_choice(normalize_role(requested_role), VALID_ROLES, "role")
        if uid == "SCU-0001":
            clean_role = "super_admin"

        override_email = emails_map.get(uid)
        existing = find_user_by_user_id(uid, include_deleted=True)
        if existing is None and override_email:
            existing = find_user_by_email(override_email, include_deleted=True)
        if existing is None:
            existing = find_user_by_name_ci(full_name, include_deleted=True)

        if existing is not None:
            updates: dict[str, Any] = {}
            if not existing.get("user_id"):
                updates["user_id"] = uid
            if uid == "SCU-0001" and existing.get("role") != "super_admin":
                updates["role"] = "super_admin"
            if updates:
                update_user_fields(existing["_id"], updates)
            preserved_accounts.append(
                {
                    "user_id": existing.get("user_id") or uid,
                    "name": existing.get("name", full_name),
                    "email": existing.get("email", ""),
                    "role": updates.get("role") or existing.get("role", clean_role),
                }
            )
            continue

        if override_email:
            clean_email = validate_email(override_email)
        else:
            slug = ".".join(full_name.lower().split())
            clean_email = f"{slug}.{uid.lower()}@campus.local"

        one_time_pw = _generate_one_time_password()
        now = datetime.now(timezone.utc)
        doc = {
            "user_id": uid,
            "email": clean_email,
            "name": full_name,
            "role": clean_role,
            "password_hash": _PH.hash(one_time_pw),
            "assigned_labs": [],
            "is_active": True,
            "is_deleted": False,
            "failed_login_count": 0,
            "locked_until": None,
            "last_login_at": None,
            "last_activity_at": None,
            "must_change_password": True,
            "created_at": now,
            "updated_at": now,
        }
        target_db["users"].insert_one(doc)
        log_event(
            actor_id=None,
            action="initial_user_created",
            target=clean_email,
            ip="cli",
            outcome="success",
            details={"user_id": uid, "role": clean_role},
        )
        created_accounts.append(
            {
                "user_id": uid,
                "name": full_name,
                "email": clean_email,
                "role": clean_role,
                "one_time_password": one_time_pw,
            }
        )

    counter_seq = ensure_user_id_counter(min_seq=6, db=target_db)
    return {
        "created": created_accounts,
        "preserved": preserved_accounts,
        "counter_seq": counter_seq,
        "next_user_id": f"SCU-{counter_seq + 1:04d}",
    }
