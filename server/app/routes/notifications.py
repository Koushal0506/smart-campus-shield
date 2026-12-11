"""Admin notification history, test-email, and resend-failed routes."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, request, url_for

from app.security.decorators import roles_required
from app.security.validators import ValidationError, validate_email
from app.services.audit_service import log_event
from app.services.email_service import (
    is_smtp_configured,
    list_email_logs,
    resend_failed_email,
    send_smtp_message,
    test_smtp_connection,
)

notifications_bp = Blueprint("notifications", __name__)


@notifications_bp.get("/notifications")
@roles_required("super_admin", "college_admin")
def notifications_index():
    """Display outbound email notification history and admin test/resend controls."""
    return render_template(
        "notifications/index.html",
        logs=list_email_logs(),
        smtp_configured=is_smtp_configured(),
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@notifications_bp.post("/notifications/test")
@roles_required("super_admin", "college_admin")
def notifications_test():
    """Send a real test email if SMTP is configured."""
    if not is_smtp_configured():
        return redirect(
            url_for(
                "notifications.notifications_index",
                error="SMTP is not configured. Set SMTP_HOST, SMTP_USER, SMTP_PASSWORD, SMTP_FROM in server/.env.",
            )
        )
    try:
        recipient = validate_email(request.form.get("recipient"), "recipient")
        send_smtp_message(
            recipient,
            "[Smart Campus Shield] SMTP Test Email",
            "This is a test email from Smart Campus Shield AI.",
            "<p>This is a test email from <strong>Smart Campus Shield AI</strong>.</p>",
        )
    except ValidationError as exc:
        return redirect(url_for("notifications.notifications_index", error=str(exc)))
    except Exception as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="email_test_sent",
            target=recipient,
            ip=request.remote_addr,
            outcome="failed",
            details={"error": f"{exc.__class__.__name__}: {exc}"[:200]},
        )
        return redirect(url_for("notifications.notifications_index", error=f"SMTP send failed: {exc}"))

    log_event(
        actor_id=g.current_user.get("_id"),
        action="email_test_sent",
        target=recipient,
        ip=request.remote_addr,
        outcome="success",
    )
    return redirect(url_for("notifications.notifications_index", message=f"Test email sent to {recipient}."))


@notifications_bp.post("/notifications/<job_id>/resend")
@roles_required("super_admin", "college_admin")
def notifications_resend(job_id: str):
    """Resend a failed or skipped notification with audit logging."""
    try:
        outcome = resend_failed_email(
            job_id,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValueError as exc:
        return redirect(url_for("notifications.notifications_index", error=str(exc)))

    if outcome == "sent":
        return redirect(url_for("notifications.notifications_index", message="Notification resent successfully."))
    return redirect(url_for("notifications.notifications_index", error=f"Resend ended with status: {outcome}"))


@notifications_bp.post("/notifications/test-connection")
@roles_required("super_admin", "college_admin")
def notifications_test_connection():
    """Verify SMTP connection and authentication without sending an email."""
    res = test_smtp_connection()
    log_event(
        actor_id=g.current_user.get("_id"),
        action="smtp_connection_tested",
        target=res.get("host") or "smtp",
        ip=request.remote_addr,
        outcome="success" if res["ok"] else "failed",
        details={"error": res.get("error")},
    )
    if res["ok"]:
        return redirect(
            url_for(
                "notifications.notifications_index",
                message=f"SMTP connection & authentication succeeded ({res['host']}:{res['port']}).",
            )
        )
    return redirect(url_for("notifications.notifications_index", error=f"SMTP check failed: {res['error']}"))
