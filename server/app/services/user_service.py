"""User management, Argon2id password hashing, policy validation, and auth service."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from flask import current_app
from pymongo.errors import DuplicateKeyError

from app.models.user import (
    count_users_by_role,
    find_user_by_email,
    find_user_by_id,
    insert_user,
    list_all_users,
    update_user_fields,
)
from app.security.permissions import VALID_ROLES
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


def list_users() -> list[dict[str, Any]]:
    """Return all users without password hashes."""
    return list_all_users()


def has_super_admin() -> bool:
    """Return True if at least one super_admin user exists."""
    return count_users_by_role("super_admin") > 0


def create_user(
    *,
    email: Any,
    name: Any,
    role: Any,
    password: Any,
    assigned_labs: list[str] | None = None,
    must_change_password: bool = False,
    actor_user: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Validate and create a new user with an Argon2id password hash."""
    clean_email = validate_email(email)
    clean_name = require_string(name, "name", min_len=2, max_len=120)
    clean_role = validate_choice(role, VALID_ROLES, "role")

    if actor_user is not None:
        if actor_user.get("role") == "college_admin" and clean_role == "super_admin":
            raise PermissionError("College Admin cannot create Super Admin accounts.")

    clean_password = validate_password_policy(password, email=clean_email, name=clean_name)
    now = datetime.now(timezone.utc)
    doc = {
        "email": clean_email,
        "name": clean_name,
        "role": clean_role,
        "password_hash": _PH.hash(clean_password),
        "assigned_labs": assigned_labs or [],
        "is_active": True,
        "failed_login_count": 0,
        "locked_until": None,
        "last_login_at": None,
        "must_change_password": bool(must_change_password),
        "created_at": now,
        "updated_at": now,
    }

    try:
        created = insert_user(doc)
    except DuplicateKeyError as exc:
        err_text = str(exc)
        if "uniq_users_username" in err_text or "username" in err_text:
            raise ValidationError("A user with this username already exists.") from exc
        raise ValidationError("A user with this email already exists.") from exc

    log_event(
        actor_id=actor_user.get("_id") if actor_user else None,
        action="user_created",
        target=clean_email,
        ip=ip_address,
        outcome="success",
        details={"role": clean_role},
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
    role: Any | None = None,
    is_active: bool | None = None,
    force_password_reset: bool = False,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Update role, active status, or password-reset flag with privilege boundaries."""
    target = find_user_by_id(target_user_id)
    if target is None:
        raise ValidationError("Target user not found.")

    actor_role = actor_user.get("role")
    if actor_role == "college_admin" and target.get("role") == "super_admin":
        raise PermissionError("College Admin cannot modify Super Admin accounts.")

    updates: dict[str, Any] = {}
    if role is not None:
        clean_role = validate_choice(role, VALID_ROLES, "role")
        if actor_role == "college_admin" and clean_role == "super_admin":
            raise PermissionError("College Admin cannot promote accounts to Super Admin.")
        updates["role"] = clean_role

    if is_active is not None:
        updates["is_active"] = bool(is_active)

    if force_password_reset:
        updates["must_change_password"] = True

    updated = update_user_fields(target["_id"], updates)
    if updated is None:
        raise ValidationError("Failed to update user.")

    log_event(
        actor_id=actor_user.get("_id"),
        action="user_updated",
        target=target.get("email"),
        ip=ip_address,
        outcome="success",
        details={
            "role_changed": "role" in updates,
            "is_active": updates.get("is_active"),
            "force_password_reset": force_password_reset,
        },
    )
    updated.pop("password_hash", None)
    return updated
