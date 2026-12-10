"""Authentication routes: login, logout, and password change."""

from __future__ import annotations

from datetime import datetime, timezone
from flask import Blueprint, g, jsonify, redirect, render_template, request, session, url_for

from app.extensions import limiter
from app.security.decorators import login_required_custom
from app.security.validators import ValidationError, is_safe_next_url
from app.services.audit_service import log_event
from app.services.user_service import AuthError, authenticate_user, change_password as svc_change_password

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    """Render login form and authenticate user credentials with session regeneration."""
    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "GET":
        return render_template("login.html", next_url=next_url, error=None)

    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"ok": False, "error": "Invalid JSON payload."}), 400
        email = payload.get("email")
        password = payload.get("password")
        next_url = payload.get("next", next_url)
    else:
        email = request.form.get("email")
        password = request.form.get("password")

    try:
        user = authenticate_user(email, password, ip_address=request.remote_addr)
    except ValidationError as exc:
        if request.is_json:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return render_template("login.html", next_url=next_url, error=str(exc)), 400
    except AuthError as exc:
        if request.is_json:
            return jsonify({"ok": False, "error": str(exc)}), 401
        return render_template("login.html", next_url=next_url, error=str(exc)), 401

    # Regenerate session state on login to prevent session-fixation attacks.
    session.clear()
    session.permanent = True
    session["user_id"] = str(user["_id"])
    session["role"] = user["role"]
    session["last_active_ts"] = datetime.now(timezone.utc).timestamp()

    if user.get("must_change_password"):
        target = url_for("auth.change_password")
    elif is_safe_next_url(next_url):
        target = next_url
    else:
        target = url_for("auth.change_password")

    if request.is_json:
        return jsonify({"ok": True, "redirect": target}), 200
    return redirect(target)


@auth_bp.post("/logout")
def logout():
    """Clear the session completely and record logout in audit_logs."""
    user_id = session.get("user_id")
    if user_id:
        log_event(
            actor_id=user_id,
            action="logout",
            target=user_id,
            ip=request.remote_addr,
            outcome="success",
        )
    session.clear()
    return redirect(url_for("auth.login"))


@auth_bp.route("/change-password", methods=["GET", "POST"])
@login_required_custom
def change_password():
    """Allow an authenticated user to update their password."""
    if request.method == "GET":
        return render_template("change_password.html", error=None, message=None)

    current_pw = request.form.get("current_password")
    new_pw = request.form.get("new_password")
    confirm_pw = request.form.get("confirm_password")

    if new_pw != confirm_pw:
        return (
            render_template(
                "change_password.html",
                error="New password and confirmation do not match.",
                message=None,
            ),
            400,
        )

    try:
        svc_change_password(
            str(g.current_user["_id"]),
            current_pw,
            new_pw,
            ip_address=request.remote_addr,
        )
    except (ValidationError, AuthError) as exc:
        return render_template("change_password.html", error=str(exc), message=None), 400

    return render_template(
        "change_password.html",
        error=None,
        message="Password updated successfully.",
    )
