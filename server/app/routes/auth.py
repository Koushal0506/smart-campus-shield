"""Authentication routes: login, logout, and password change."""

from __future__ import annotations

from datetime import datetime, timezone
from flask import Blueprint, g, jsonify, redirect, render_template, request, session, url_for

from app.extensions import limiter
from app.models.student import find_student_by_email, find_student_by_user_id, update_student_fields
from app.models.user import find_user_by_email, find_user_by_id, update_user_fields
from app.security.decorators import login_required_custom
from app.security.validators import ValidationError, is_safe_next_url, validate_email
from app.services.audit_service import log_event
from app.services.email_service import (
    consume_auth_token,
    create_auth_token,
    send_password_changed_confirmation,
    send_password_reset_email,
    send_student_welcome_and_verification_email,
)
from app.services.user_service import (
    _PH,
    AuthError,
    authenticate_user,
    change_password as svc_change_password,
    validate_password_policy,
)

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
        target = url_for("dashboard.index")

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


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def forgot_password():
    """Initiate a single-use password reset email without leaking account existence."""
    if request.method == "GET":
        return render_template("forgot_password.html", error=None, message=None)

    raw_email = request.form.get("email", "")
    try:
        clean_email = validate_email(raw_email)
    except ValidationError as exc:
        return render_template("forgot_password.html", error=str(exc), message=None), 400

    user = find_user_by_email(clean_email)
    if user is not None and user.get("is_active", False):
        token = create_auth_token(
            purpose="password_reset",
            user_id=str(user["_id"]),
            email=clean_email,
            ttl_minutes=30,
        )
        send_password_reset_email(user, reset_token=token)
        log_event(
            actor_id=user["_id"],
            action="password_reset_requested",
            target=clean_email,
            ip=request.remote_addr,
            outcome="success",
        )

    return render_template(
        "forgot_password.html",
        error=None,
        message="If an active account exists for that email, a password reset link has been sent.",
    )


@auth_bp.route("/reset-password", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def reset_password():
    """Validate single-use reset token, update password, and send confirmation email."""
    token = (request.args.get("token") or request.form.get("token") or "").strip()
    if request.method == "GET":
        return render_template("reset_password.html", token=token, error=None, message=None)

    new_pw = request.form.get("new_password")
    confirm_pw = request.form.get("confirm_password")
    if new_pw != confirm_pw:
        return render_template("reset_password.html", token=token, error="Passwords do not match.", message=None), 400

    consumed = consume_auth_token(purpose="password_reset", raw_token=token)
    if consumed is None:
        return render_template(
            "reset_password.html",
            token=token,
            error="Invalid, expired, or already-used password reset token.",
            message=None,
        ), 400

    user = find_user_by_id(consumed["user_id"])
    if user is None or not user.get("is_active", False):
        return render_template("reset_password.html", token=token, error="Account is unavailable.", message=None), 400

    try:
        clean_new = validate_password_policy(
            new_pw, email=user.get("email", ""), name=user.get("name", "")
        )
    except ValidationError as exc:
        return render_template("reset_password.html", token=token, error=str(exc), message=None), 400

    update_user_fields(
        user["_id"],
        {"password_hash": _PH.hash(clean_new), "must_change_password": False, "failed_login_count": 0, "locked_until": None},
    )
    send_password_changed_confirmation(user)
    log_event(
        actor_id=user["_id"],
        action="password_reset_completed",
        target=user.get("email"),
        ip=request.remote_addr,
        outcome="success",
    )
    return render_template(
        "reset_password.html",
        token="",
        error=None,
        message="Password updated successfully. You may now sign in.",
    )


@auth_bp.get("/verify-email")
def verify_email():
    """Verify student email ownership using a single-use token."""
    token = request.args.get("token", "").strip()
    consumed = consume_auth_token(purpose="email_verify", raw_token=token)
    if consumed is None:
        return (
            render_template(
                "verify_email.html",
                success=False,
                message="Invalid, expired, or already-used verification link.",
            ),
            400,
        )

    uid = consumed["user_id"]
    update_student_fields(uid, {"email_verified": True, "email_verified_at": datetime.now(timezone.utc)})
    log_event(
        actor_id=None,
        action="email_verified",
        target=uid,
        ip=request.remote_addr,
        outcome="success",
    )
    return render_template(
        "verify_email.html",
        success=True,
        message=f"Email verified successfully for User ID {uid}.",
    )


@auth_bp.post("/resend-verification")
@limiter.limit("5 per hour")
def resend_verification():
    """Resend email verification link for a registered student with rate limiting."""
    raw_email = request.form.get("email", "")
    try:
        clean_email = validate_email(raw_email)
    except ValidationError:
        return jsonify({"ok": False, "error": "Invalid email address."}), 400

    student = find_student_by_email(clean_email)
    if student is not None and not student.get("email_verified"):
        token = create_auth_token(
            purpose="email_verify",
            user_id=student["user_id"],
            email=clean_email,
            ttl_minutes=30,
        )
        send_student_welcome_and_verification_email(student, verify_token=token)
    return jsonify({"ok": True, "message": "If eligible, a verification email has been queued."}), 200
