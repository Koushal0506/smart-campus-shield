"""API key authentication middleware for user/service SC_API_* credentials."""

from __future__ import annotations

from datetime import datetime, timezone
from functools import wraps
from flask import current_app, g, has_app_context, jsonify, request

from app.models.api_credential import (
    API_KEY_PREFIX,
    find_active_api_credential_by_raw_key,
    touch_api_credential_usage,
)
from app.models.user import find_user_by_user_id, update_user_fields
from app.security.permissions import role_has_permission
from app.services.audit_service import log_event

_GENERIC_API_AUTH_ERROR = "Invalid or revoked API key."


def _extract_raw_api_key() -> str | None:
    """Extract SC_API_* token from Authorization: Bearer or X-Api-Key header."""
    auth_header = request.headers.get("Authorization", "")
    if isinstance(auth_header, str) and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token.startswith(API_KEY_PREFIX):
            return token

    x_api_key = request.headers.get("X-Api-Key", "")
    if isinstance(x_api_key, str):
        token = x_api_key.strip()
        if token.startswith(API_KEY_PREFIX):
            return token
    return None


def api_key_required(*required_permissions: str):
    """Authenticate API requests using SC_API_* credentials with RBAC checks."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            raw_key = _extract_raw_api_key()
            if not raw_key:
                return jsonify({"ok": False, "error": _GENERIC_API_AUTH_ERROR}), 401

            cred = find_active_api_credential_by_raw_key(raw_key)
            if cred is None:
                if has_app_context():
                    current_app.logger.info(
                        "api_key_auth rejected: prefix=%s... path=%s reason=invalid_or_revoked",
                        raw_key[:13],
                        request.path,
                    )
                log_event(
                    actor_id=None,
                    action="api_key_auth_failed",
                    target=request.path,
                    ip=request.remote_addr,
                    outcome="failure",
                    details={"reason": "invalid_or_revoked"},
                )
                return jsonify({"ok": False, "error": _GENERIC_API_AUTH_ERROR}), 401

            owner = find_user_by_user_id(cred.get("user_id", ""))
            if owner is None or not owner.get("is_active", False) or owner.get("is_deleted", False):
                return jsonify({"ok": False, "error": _GENERIC_API_AUTH_ERROR}), 401

            role = owner.get("role")
            missing = [p for p in required_permissions if not role_has_permission(role, p)]
            if missing:
                log_event(
                    actor_id=owner.get("_id"),
                    action="api_key_permission_denied",
                    target=request.path,
                    ip=request.remote_addr,
                    outcome="denied",
                    details={"credential_id": cred["credential_id"], "missing_permissions": missing},
                )
                return jsonify({"ok": False, "error": "Insufficient permissions for API key."}), 403

            if has_app_context():
                current_app.logger.info(
                    "api_key_auth accepted: credential_id=%s user_id=%s path=%s",
                    cred["credential_id"],
                    owner.get("user_id"),
                    request.path,
                )
            touch_api_credential_usage(cred["credential_id"])
            update_user_fields(owner["_id"], {"last_activity_at": datetime.now(timezone.utc)})
            owner.pop("password_hash", None)
            g.api_credential = cred
            g.current_user = owner
            return view_func(*args, **kwargs)

        return wrapped

    return decorator
