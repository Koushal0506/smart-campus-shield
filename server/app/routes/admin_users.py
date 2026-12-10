"""Minimal user administration routes for super_admin and college_admin."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, request, url_for

from app.security.decorators import permission_required
from app.security.permissions import VALID_ROLES
from app.security.validators import ValidationError
from app.services.audit_service import log_event
from app.services.user_service import create_user, list_users, update_user_admin

admin_users_bp = Blueprint("admin_users", __name__, url_prefix="/admin/users")


def _creatable_roles(actor_role: str) -> list[str]:
    """Return roles that the current admin is permitted to assign."""
    if actor_role == "college_admin":
        return [r for r in VALID_ROLES if r != "super_admin"]
    return list(VALID_ROLES)


@admin_users_bp.get("")
@permission_required("users.manage")
def users_list():
    """List all user accounts and render minimal creation/update forms."""
    users = list_users()
    roles = _creatable_roles(g.current_user.get("role", ""))
    return render_template(
        "admin_users.html",
        users=users,
        roles=roles,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@admin_users_bp.post("")
@permission_required("users.manage")
def users_create():
    """Create a new user account, enforcing super_admin protection."""
    email = request.form.get("email")
    name = request.form.get("name")
    role = request.form.get("role")
    password = request.form.get("password")
    must_change = request.form.get("must_change_password") == "on"

    try:
        create_user(
            email=email,
            name=name,
            role=role,
            password=password,
            must_change_password=must_change,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=str(email or ""),
            ip=request.remote_addr,
            outcome="denied",
            details={"reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        users = list_users()
        roles = _creatable_roles(g.current_user.get("role", ""))
        return (
            render_template(
                "admin_users.html",
                users=users,
                roles=roles,
                error=str(exc),
                message=None,
            ),
            400,
        )

    return redirect(url_for("admin_users.users_list", message="User created."))


@admin_users_bp.post("/<user_id>/update")
@permission_required("users.manage")
def users_update(user_id: str):
    """Update a user's role, active status, or force password reset."""
    role = request.form.get("role")
    is_active = request.form.get("is_active") == "on"
    force_reset = request.form.get("force_password_reset") == "on"

    try:
        update_user_admin(
            user_id,
            role=role,
            is_active=is_active,
            force_password_reset=force_reset,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=user_id,
            ip=request.remote_addr,
            outcome="denied",
            details={"reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        return redirect(url_for("admin_users.users_list", error=str(exc)))

    return redirect(url_for("admin_users.users_list", message="User updated."))
