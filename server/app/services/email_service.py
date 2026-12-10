"""Outbound SMTP email notification service, templates, retry queue, and recovery."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import html
import logging
import os
import smtplib
from typing import Any
from bson import ObjectId
from flask import has_app_context, current_app
from pymongo import DESCENDING
from pymongo.database import Database

from app.models.db import get_db
from app.services.audit_service import log_event

_LOGGER = logging.getLogger(__name__)
_EMAIL_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scs-email")
_SMTP_PLACEHOLDERS = {
    "smtp.example.com",
    "your-smtp-username",
    "your-smtp-password",
    "noreply@example.com",
}


def _cfg(key: str, default: Any = "") -> Any:
    if has_app_context():
        return current_app.config.get(key, default)
    return os.environ.get(key, default)


def is_smtp_configured() -> bool:
    """Return True if all required SMTP settings are present and non-placeholder."""
    host = str(_cfg("SMTP_HOST", "") or "").strip()
    user = str(_cfg("SMTP_USER", "") or "").strip()
    pw = str(_cfg("SMTP_PASSWORD", "") or "").strip()
    sender = str(_cfg("SMTP_FROM", "") or "").strip()
    if not (host and user and pw and sender):
        return False
    if {host.lower(), user.lower(), pw.lower(), sender.lower()} & _SMTP_PLACEHOLDERS:
        return False
    return True


def build_incident_email_bodies(
    incident: dict[str, Any],
    *,
    base_url: str | None = None,
) -> tuple[str, str, str]:
    """Build (subject, plain_text, escaped_html) for an incident alert without personal details."""
    root = (base_url or str(_cfg("APP_BASE_URL", "http://127.0.0.1:5000"))).rstrip("/")
    inc_id = str(incident.get("_id"))
    inc_url = f"{root}/incidents/{inc_id}"

    device_id = str(incident.get("device_id") or "Unknown")
    lab_code = str(incident.get("lab_code") or "Unknown")
    branch = str(incident.get("branch") or "-")
    section = str(incident.get("section") or "-")
    category = str(incident.get("category") or "policy")
    duration_sec = int(incident.get("sample_count", 1)) * 10
    risk_score = int(incident.get("risk_score", 0))
    started = incident.get("started_at") or incident.get("created_at")
    ts_str = (
        started.strftime("%Y-%m-%d %H:%M:%S UTC")
        if isinstance(started, datetime)
        else str(started or "-")
    )

    subject = f"[Smart Campus Shield] {category.upper()} Alert - {lab_code} ({device_id})"

    text_body = (
        f"Smart Campus Shield AI - Incident Alert\n"
        f"----------------------------------------\n"
        f"Device: {device_id}\n"
        f"Lab: {lab_code}\n"
        f"Branch / Section: {branch} / {section}\n"
        f"Category: {category}\n"
        f"Estimated Duration: {duration_sec}s\n"
        f"Risk Score: {risk_score}/100\n"
        f"Timestamp: {ts_str}\n"
        f"Incident Link: {inc_url}\n\n"
        f"Instructions for Faculty:\n"
        f"Please review the incident in the dashboard, verify classroom context, "
        f"and acknowledge, resolve, or mark false positive with resolution notes.\n"
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<body style="font-family: system-ui, sans-serif; color: #0f172a;">
  <h2 style="color: #b91c1c;">Smart Campus Shield AI - Incident Alert</h2>
  <table cellpadding="6" cellspacing="0" border="1" style="border-collapse: collapse;">
    <tr><th align="left">Device</th><td>{html.escape(device_id)}</td></tr>
    <tr><th align="left">Lab</th><td>{html.escape(lab_code)}</td></tr>
    <tr><th align="left">Branch / Section</th><td>{html.escape(branch)} / {html.escape(section)}</td></tr>
    <tr><th align="left">Category</th><td>{html.escape(category)}</td></tr>
    <tr><th align="left">Estimated Duration</th><td>{duration_sec}s</td></tr>
    <tr><th align="left">Risk Score</th><td>{risk_score}/100</td></tr>
    <tr><th align="left">Timestamp</th><td>{html.escape(ts_str)}</td></tr>
  </table>
  <p><a href="{html.escape(inc_url)}">Open Incident Details</a></p>
  <p><strong>Instructions for Faculty:</strong> Please review this alert in the dashboard,
  verify classroom context, and update the incident status with resolution notes.</p>
</body>
</html>"""

    return subject, text_body, html_body


def send_smtp_message(to_email: str, subject: str, text_body: str, html_body: str) -> None:
    """Send an email via smtplib with STARTTLS. Raises on failure."""
    host = str(_cfg("SMTP_HOST", "")).strip()
    port = int(_cfg("SMTP_PORT", 587))
    user = str(_cfg("SMTP_USER", "")).strip()
    password = str(_cfg("SMTP_PASSWORD", "")).strip()
    sender = str(_cfg("SMTP_FROM", "")).strip()
    use_tls = bool(_cfg("SMTP_USE_TLS", True))
    timeout = int(_cfg("SMTP_TIMEOUT_SECONDS", 15))

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    with smtplib.SMTP(host, port, timeout=timeout) as server:
        server.ehlo()
        if use_tls:
            server.starttls()
            server.ehlo()
        server.login(user, password)
        server.send_message(msg)


def _within_hourly_limit(recipient: str, db: Database) -> bool:
    limit = int(_cfg("EMAIL_MAX_PER_RECIPIENT_PER_HOUR", 10))
    cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    sent_count = db["email_logs"].count_documents(
        {"recipient": recipient, "status": "sent", "sent_at": {"$gte": cutoff}}
    )
    return sent_count < limit


def process_email_job(job_id: ObjectId, db: Database | None = None) -> str:
    """Attempt to deliver a queued email_logs job (max 3 attempts with exponential backoff)."""
    target_db = db if db is not None else get_db()
    job = target_db["email_logs"].find_one({"_id": job_id})
    if job is None or job.get("status") in {"sent", "skipped:smtp_not_configured", "skipped_rate_limit"}:
        return str(job.get("status") if job else "missing")

    if not is_smtp_configured():
        target_db["email_logs"].update_one(
            {"_id": job_id},
            {
                "$set": {
                    "status": "skipped:smtp_not_configured",
                    "error_summary": "SMTP credentials not configured.",
                    "updated_at": datetime.now(timezone.utc),
                }
            },
        )
        return "skipped:smtp_not_configured"

    attempts = int(job.get("attempts", 0)) + 1
    max_attempts = int(job.get("max_attempts", 3))
    now = datetime.now(timezone.utc)

    target_db["email_logs"].update_one(
        {"_id": job_id},
        {"$set": {"status": "sending", "attempts": attempts, "updated_at": now}},
    )

    try:
        send_smtp_message(
            job["recipient"],
            job["subject"],
            job["text_body"],
            job["html_body"],
        )
    except Exception as exc:
        err_msg = f"{exc.__class__.__name__}: {exc}"[:300]
        if attempts < max_attempts:
            backoff_seconds = 30 * (2 ** (attempts - 1))
            target_db["email_logs"].update_one(
                {"_id": job_id},
                {
                    "$set": {
                        "status": "pending",
                        "error_summary": err_msg,
                        "next_attempt_at": datetime.now(timezone.utc) + timedelta(seconds=backoff_seconds),
                        "updated_at": datetime.now(timezone.utc),
                    }
                },
            )
            return "pending"
        target_db["email_logs"].update_one(
            {"_id": job_id},
            {
                "$set": {
                    "status": "failed",
                    "error_summary": err_msg,
                    "updated_at": datetime.now(timezone.utc),
                }
            },
        )
        return "failed"

    target_db["email_logs"].update_one(
        {"_id": job_id},
        {
            "$set": {
                "status": "sent",
                "error_summary": None,
                "sent_at": datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
            }
        },
    )
    return "sent"


def _run_email_job_safe(job_id: ObjectId) -> None:
    try:
        process_email_job(job_id)
    except Exception:
        _LOGGER.exception("Background email worker error for job %s", job_id)


def queue_incident_notification(
    incident: dict[str, Any],
    *,
    is_escalation: bool = False,
    db: Database | None = None,
    async_send: bool = True,
) -> ObjectId | None:
    """Queue an incident alert email with duplicate prevention and hourly rate limits."""
    target_db = db if db is not None else get_db()
    recipient = str(incident.get("assigned_to_email") or "").strip().lower()
    if not recipient:
        return None

    inc_id = incident["_id"]
    if not is_escalation:
        existing = target_db["email_logs"].find_one(
            {
                "incident_id": inc_id,
                "recipient": recipient,
                "is_escalation": {"$ne": True},
                "status": {"$in": ["pending", "sending", "sent", "skipped:smtp_not_configured"]},
            }
        )
        if existing is not None:
            return None

    subject, text_body, html_body = build_incident_email_bodies(incident)
    if is_escalation:
        subject = f"[ESCALATION] {subject}"

    now = datetime.now(timezone.utc)
    if not _within_hourly_limit(recipient, target_db):
        res = target_db["email_logs"].insert_one(
            {
                "incident_id": inc_id,
                "recipient": recipient,
                "subject": subject,
                "text_body": text_body,
                "html_body": html_body,
                "is_escalation": is_escalation,
                "status": "skipped_rate_limit",
                "attempts": 0,
                "max_attempts": 3,
                "error_summary": "Per-recipient hourly rate limit exceeded.",
                "created_at": now,
                "updated_at": now,
            }
        )
        return res.inserted_id

    if not is_smtp_configured():
        res = target_db["email_logs"].insert_one(
            {
                "incident_id": inc_id,
                "recipient": recipient,
                "subject": subject,
                "text_body": text_body,
                "html_body": html_body,
                "is_escalation": is_escalation,
                "status": "skipped:smtp_not_configured",
                "attempts": 0,
                "max_attempts": 3,
                "error_summary": "SMTP credentials not configured.",
                "created_at": now,
                "updated_at": now,
            }
        )
        return res.inserted_id

    res = target_db["email_logs"].insert_one(
        {
            "incident_id": inc_id,
            "recipient": recipient,
            "subject": subject,
            "text_body": text_body,
            "html_body": html_body,
            "is_escalation": is_escalation,
            "status": "pending",
            "attempts": 0,
            "max_attempts": 3,
            "next_attempt_at": now,
            "error_summary": None,
            "created_at": now,
            "updated_at": now,
        }
    )
    if async_send:
        _EMAIL_EXECUTOR.submit(_run_email_job_safe, res.inserted_id)
    return res.inserted_id


def recover_pending_email_jobs(db: Database | None = None, *, async_send: bool = True) -> int:
    """Recover pending or interrupted sending jobs after server restart."""
    target_db = db if db is not None else get_db()
    now = datetime.now(timezone.utc)
    # Reset any jobs left in 'sending' during an unclean shutdown.
    target_db["email_logs"].update_many(
        {"status": "sending"},
        {"$set": {"status": "pending", "next_attempt_at": now, "updated_at": now}},
    )
    pending = list(
        target_db["email_logs"].find(
            {"status": "pending", "attempts": {"$lt": 3}}
        ).limit(50)
    )
    for job in pending:
        if async_send:
            _EMAIL_EXECUTOR.submit(_run_email_job_safe, job["_id"])
        else:
            process_email_job(job["_id"], db=target_db)
    return len(pending)


def resend_failed_email(
    job_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> str:
    """Reset a failed/skipped email job and attempt delivery immediately, with audit log."""
    target_db = db if db is not None else get_db()
    if not ObjectId.is_valid(job_id):
        raise ValueError("Invalid notification job ID.")
    oid = ObjectId(job_id)
    job = target_db["email_logs"].find_one({"_id": oid})
    if job is None:
        raise ValueError("Notification record not found.")

    target_db["email_logs"].update_one(
        {"_id": oid},
        {
            "$set": {
                "status": "pending",
                "attempts": 0,
                "next_attempt_at": datetime.now(timezone.utc),
                "error_summary": None,
            }
        },
    )
    outcome = process_email_job(oid, db=target_db)
    log_event(
        actor_id=actor_user.get("_id"),
        action="email_resend_requested",
        target=job_id,
        ip=ip_address,
        outcome=outcome,
        details={"recipient": job.get("recipient")},
    )
    return outcome


def list_email_logs(db: Database | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent email notification logs."""
    target_db = db if db is not None else get_db()
    return list(target_db["email_logs"].find({}).sort("created_at", DESCENDING).limit(limit))
