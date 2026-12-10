"""Authentication and RBAC route decorators."""

from __future__ import annotations

from datetime import datetime, timezone
from functools import wraps
from flask import g, jsonify, redirect, render_template, request, session, url_for

from app.security.permissions import role_has_permission
from app.services.audit_service import log_event
from app.services.user_service import get_user_by_id


def _unauthenticated_response():
    """Return 401 JSON for /api/* paths or redirect to login for HTML routes."""
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "Authentication required."}), 401
    return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))


def _forbidden_response(message: str = "You do not have permission to access this resource."):
    """Return 403 JSON for /api/* paths or HTML error page for web routes."""
    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": message}), 403
    return render_template("error.html", status_code=403, message=message), 403


def _load_authenticated_user():
    """Load and validate the current session user, enforcing idle timeout."""
    user_id = session.get("user_id")
    if not user_id:
        return None

    # Enforce server-side idle timeout in addition to cookie expiration.
    last_active_ts = session.get("last_active_ts")
    now_ts = datetime.now(timezone.utc).timestamp()
    idle_limit_seconds = int(
        __import__("flask").current_app.config.get("PERMANENT_SESSION_LIFETIME_MINUTES", 30)
    ) * 60
    if isinstance(last_active_ts, (int, float)) and (now_ts - last_active_ts) > idle_limit_seconds:
        session.clear()
        return None

    user = get_user_by_id(user_id)
    if not user or not user.get("is_active", False):
        session.clear()
        return None

    session["last_active_ts"] = now_ts
    g.current_user = user
    return user


def login_required_custom(view_func):
    """Require an authenticated, active user session."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        user = _load_authenticated_user()
        if user is None:
            return _unauthenticated_response()

        # Force users flagged with must_change_password to update their password first.
        if (
            user.get("must_change_password")
            and request.endpoint not in {"auth.change_password", "auth.logout"}
            and not request.path.startswith("/api/")
        ):
            return redirect(url_for("auth.change_password"))

        return view_func(*args, **kwargs)

    return wrapped


def roles_required(*allowed_roles: str):
    """Require an authenticated user whose role is in allowed_roles."""

    def decorator(view_func):
        @wraps(view_func)
        @login_required_custom
        def wrapped(*args, **kwargs):
            user = g.current_user
            if user.get("role") not in allowed_roles:
                log_event(
                    actor_id=user.get("_id"),
                    action="permission_denied",
                    target=request.path,
                    ip=request.remote_addr,
                    outcome="denied",
                    details={"required_roles": list(allowed_roles), "user_role": user.get("role")},
                )
                return _forbidden_response()
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


def permission_required(*required_permissions: str):
    """Require an authenticated user whose role grants all required_permissions."""

    def decorator(view_func):
        @wraps(view_func)
        @login_required_custom
        def wrapped(*args, **kwargs):
            user = g.current_user
            role = user.get("role")
            missing = [p for p in required_permissions if not role_has_permission(role, p)]
            if missing:
                log_event(
                    actor_id=user.get("_id"),
                    action="permission_denied",
                    target=request.path,
                    ip=request.remote_addr,
                    outcome="denied",
                    details={"missing_permissions": missing, "user_role": role},
                )
                return _forbidden_response()
            return view_func(*args, **kwargs)

        return wrapped

    return decorator
