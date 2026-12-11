"""Outbound SMTP email notification service, templates, retry queue, and recovery."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import html
import logging
import os
import secrets
import smtplib
from typing import Any
from bson import ObjectId
from flask import has_app_context, current_app
from pymongo import DESCENDING, ReturnDocument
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
        if current_app.config.get("TESTING", False) and key in os.environ:
            return os.environ[key]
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
    """Build (subject, plain_text, escaped_html) for an incident alert without personal secrets."""
    root = (base_url or str(_cfg("APP_BASE_URL", "http://127.0.0.1:5000"))).rstrip("/")
    inc_id = str(incident.get("_id"))
    inc_url = f"{root}/incidents/{inc_id}"

    student_id = str(incident.get("student_user_id") or "Unassigned")
    student_name = str(incident.get("student_name") or "Unassigned")
    device_id = str(incident.get("device_id") or "Unknown")
    device_name = str(incident.get("device_name") or incident.get("hostname") or "Unknown")
    lab_code = str(incident.get("lab_code") or "Unknown")
    branch = str(incident.get("branch") or "-")
    section = str(incident.get("section") or "-")
    category = str(incident.get("category") or "policy")
    severity = str(incident.get("severity") or "medium").upper()
    target_item = str(incident.get("domain") or incident.get("app_name") or "-")
    policy_name = str(incident.get("matched_rule") or category)
    ai_analysis = str(incident.get("ai_explanation") or "Pending / Rule-based detection")
    ai_conf_pct = int(round(float(incident.get("ml_confidence", 0.0) or 0.0) * 100))
    block_status = str(incident.get("block_status") or incident.get("auto_response_status") or "not_triggered")
    duration_sec = int(incident.get("sample_count", 1)) * 10
    risk_score = int(incident.get("risk_score", 0))
    started = incident.get("started_at") or incident.get("created_at")
    if isinstance(started, datetime):
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        ist_tz = timezone(timedelta(hours=5, minutes=30), name="IST")
        ist_dt = started.astimezone(ist_tz)
        ts_str = ist_dt.strftime("%Y-%m-%d %H:%M:%S IST")
    else:
        ts_str = str(started or "-")

    subject = "Smart Campus Shield AI – Restricted Activity Alert"

    text_body = (
        f"Dear Faculty Member,\n\n"
        f"Smart Campus Shield AI has detected a restricted activity on a registered laboratory device.\n\n"
        f"Incident Details:\n\n"
        f"- Incident Reference: {inc_id}\n"
        f"- Student ID: {student_id}\n"
        f"- Student Name: {student_name}\n"
        f"- Branch: {branch}\n"
        f"- Section: {section}\n"
        f"- Lab: {lab_code}\n"
        f"- Device ID: {device_id}\n"
        f"- Device Name: {device_name}\n"
        f"- Detected Activity: {category} ({duration_sec}s, Risk {risk_score}/100)\n"
        f"- Website/Application: {target_item}\n"
        f"- AI Confidence: {ai_conf_pct}%\n"
        f"- Enforcement Status: {block_status}\n"
        f"- Detection Time: {ts_str}\n"
        f"- Severity: {severity}\n"
        f"- AI Analysis: {ai_analysis}\n"
        f"- Policy Violation: {policy_name}\n\n"
        f"Recommended Action:\n"
        f"Please review this incident through the Smart Campus Shield AI faculty dashboard: {inc_url}\n\n"
        f"This is an automated monitoring notification. Please verify the incident before taking any disciplinary action.\n\n"
        f"Regards,\n"
        f"Smart Campus Shield AI\n"
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<body style="font-family: system-ui, sans-serif; color: #0f172a;">
  <h2 style="color: #b91c1c;">Smart Campus Shield AI &ndash; Restricted Activity Alert</h2>
  <p>Dear Faculty Member,</p>
  <p>Smart Campus Shield AI has detected a restricted activity on a registered laboratory device.</p>
  <table cellpadding="6" cellspacing="0" border="1" style="border-collapse: collapse;">
    <tr><th align="left">Incident Reference</th><td>{html.escape(inc_id)}</td></tr>
    <tr><th align="left">Student ID</th><td>{html.escape(student_id)}</td></tr>
    <tr><th align="left">Student Name</th><td>{html.escape(student_name)}</td></tr>
    <tr><th align="left">Branch / Section</th><td>{html.escape(branch)} / {html.escape(section)}</td></tr>
    <tr><th align="left">Lab</th><td>{html.escape(lab_code)}</td></tr>
    <tr><th align="left">Device ID</th><td>{html.escape(device_id)}</td></tr>
    <tr><th align="left">Device Name</th><td>{html.escape(device_name)}</td></tr>
    <tr><th align="left">Detected Activity</th><td>{html.escape(category)} ({duration_sec}s, Risk {risk_score}/100)</td></tr>
    <tr><th align="left">Website/Application</th><td>{html.escape(target_item)}</td></tr>
    <tr><th align="left">Detection Time</th><td>{html.escape(ts_str)}</td></tr>
    <tr><th align="left">Severity</th><td>{html.escape(severity)}</td></tr>
    <tr><th align="left">AI Confidence</th><td>{ai_conf_pct}%</td></tr>
    <tr><th align="left">AI Analysis</th><td>{html.escape(ai_analysis)}</td></tr>
    <tr><th align="left">Policy Violation</th><td>{html.escape(policy_name)}</td></tr>
    <tr><th align="left">Enforcement Status</th><td>{html.escape(block_status)}</td></tr>
  </table>
  <p><a href="{html.escape(inc_url)}">Review Incident in Faculty Dashboard</a></p>
  <p><em>This is an automated monitoring notification. Please verify the incident before taking any disciplinary action.</em></p>
  <p>Regards,<br/>Smart Campus Shield AI</p>
</body>
</html>"""

    return subject, text_body, html_body


def _is_test_runtime() -> bool:
    """Return True when running under pytest or Flask TESTING mode."""
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return True
    return has_app_context() and bool(current_app.config.get("TESTING", False))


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


_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def queue_incident_notification(
    incident: dict[str, Any],
    *,
    is_escalation: bool = False,
    db: Database | None = None,
    async_send: bool = True,
) -> ObjectId | None:
    """Queue an incident alert email with faculty-mapping check, severity threshold, cooldown, and dedupe."""
    target_db = db if db is not None else get_db()
    recipient = str(incident.get("assigned_to_email") or "").strip().lower()
    inc_id = incident["_id"]
    now = datetime.now(timezone.utc)

    # Record missing faculty mapping visibly instead of dropping silently.
    if not recipient:
        res = target_db["email_logs"].insert_one(
            {
                "incident_id": inc_id,
                "device_id": incident.get("device_id"),
                "category": "incident_alert",
                "recipient": None,
                "subject": "Smart Campus Shield AI – Restricted Activity Alert",
                "status": "pending_faculty_mapping",
                "attempts": 0,
                "max_attempts": 3,
                "error_summary": "No faculty or lab_admin mapped for this branch/section/lab.",
                "created_at": now,
                "updated_at": now,
            }
        )
        return res.inserted_id

    # Respect configured minimum notification severity (critical always sends immediately).
    det_cfg_doc = target_db["settings"].find_one({"key": "detection_config"})
    det_cfg = det_cfg_doc.get("value", {}) if det_cfg_doc and isinstance(det_cfg_doc.get("value"), dict) else {}
    min_sev = str(det_cfg.get("notification_min_severity", "low")).lower()
    inc_sev = str(incident.get("severity", "medium")).lower()
    if not is_escalation and inc_sev != "critical":
        if _SEVERITY_RANK.get(inc_sev, 2) < _SEVERITY_RANK.get(min_sev, 1):
            return None

    # Per-device / per-student notification cooldown (skipped for critical or escalation).
    cooldown_min = int(det_cfg.get("notification_cooldown_minutes", 0) or 0)
    if not is_escalation and inc_sev != "critical" and cooldown_min > 0 and incident.get("device_id"):
        cd_cutoff = now - timedelta(minutes=cooldown_min)
        recent_cd = target_db["email_logs"].find_one(
            {
                "device_id": incident.get("device_id"),
                "recipient": recipient,
                "status": {"$in": ["pending", "sending", "sent"]},
                "created_at": {"$gte": cd_cutoff},
            }
        )
        if recent_cd is not None:
            return None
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
            "device_id": incident.get("device_id"),
            "category": "incident_alert",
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
        if _is_test_runtime():
            return res.inserted_id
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


def test_smtp_connection() -> dict[str, Any]:
    """Verify SMTP connectivity and authentication without sending an email or exposing secrets."""
    if not is_smtp_configured():
        return {"ok": False, "configured": False, "error": "SMTP environment variables are missing or placeholders."}
    host = str(_cfg("SMTP_HOST", "")).strip()
    port = int(_cfg("SMTP_PORT", 587))
    user = str(_cfg("SMTP_USER", "")).strip()
    password = str(_cfg("SMTP_PASSWORD", "")).strip()
    use_tls = bool(_cfg("SMTP_USE_TLS", True))
    timeout = int(_cfg("SMTP_TIMEOUT_SECONDS", 15))
    try:
        with smtplib.SMTP(host, port, timeout=timeout) as server:
            server.ehlo()
            if use_tls:
                server.starttls()
                server.ehlo()
            server.login(user, password)
        return {"ok": True, "configured": True, "host": host, "port": port, "error": None}
    except Exception as exc:
        return {
            "ok": False,
            "configured": True,
            "host": host,
            "port": port,
            "error": f"{exc.__class__.__name__}: {exc}"[:200],
        }


def queue_generic_email(
    *,
    recipient: str,
    subject: str,
    text_body: str,
    html_body: str,
    category: str = "system",
    db: Database | None = None,
    async_send: bool = True,
) -> ObjectId | None:
    """Queue and dispatch a general transactional/notification email via email_logs."""
    target_db = db if db is not None else get_db()
    clean_recip = str(recipient or "").strip().lower()
    if not clean_recip or "@" not in clean_recip:
        return None
    if not _within_hourly_limit(clean_recip, target_db):
        now = datetime.now(timezone.utc)
        res = target_db["email_logs"].insert_one(
            {
                "category": category,
                "recipient": clean_recip,
                "subject": subject,
                "status": "skipped_rate_limit",
                "attempts": 0,
                "error_summary": "Hourly per-recipient email limit reached.",
                "created_at": now,
                "updated_at": now,
            }
        )
        return res.inserted_id

    now = datetime.now(timezone.utc)
    res = target_db["email_logs"].insert_one(
        {
            "category": category,
            "recipient": clean_recip,
            "subject": subject,
            "text_body": text_body,
            "html_body": html_body,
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
        if _is_test_runtime():
            return res.inserted_id
        _EMAIL_EXECUTOR.submit(_run_email_job_safe, res.inserted_id)
    else:
        process_email_job(res.inserted_id, db=target_db)
    return res.inserted_id


# ---------------------------------------------------------------------------
# Single-Use Auth Tokens (Email Verification & Password Reset)
# ---------------------------------------------------------------------------


def create_auth_token(
    *,
    purpose: str,
    user_id: str,
    email: str,
    ttl_minutes: int = 30,
    db: Database | None = None,
) -> str:
    """Create a single-use hashed token for email_verify or password_reset."""
    target_db = db if db is not None else get_db()
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    target_db["auth_tokens"].insert_one(
        {
            "purpose": purpose,
            "token_hash": token_hash,
            "user_id": str(user_id),
            "email": email.strip().lower(),
            "used_at": None,
            "expires_at": now + timedelta(minutes=max(5, int(ttl_minutes))),
            "created_at": now,
        }
    )
    return raw_token


def consume_auth_token(
    *,
    purpose: str,
    raw_token: str,
    db: Database | None = None,
) -> dict[str, Any] | None:
    """Atomically verify and consume a single-use token."""
    if not raw_token or not isinstance(raw_token, str):
        return None
    target_db = db if db is not None else get_db()
    token_hash = hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    return target_db["auth_tokens"].find_one_and_update(
        {
            "purpose": purpose,
            "token_hash": token_hash,
            "used_at": None,
            "expires_at": {"$gt": now},
        },
        {"$set": {"used_at": now}},
        return_document=ReturnDocument.AFTER,
    )


def send_student_welcome_and_verification_email(
    student: dict[str, Any],
    *,
    verify_token: str | None = None,
    db: Database | None = None,
    async_send: bool = True,
) -> ObjectId | None:
    """Send welcome & optional email-verification link after student registration (never sends secrets)."""
    target_db = db if db is not None else get_db()
    recipient = str(student.get("email") or "").strip().lower()
    if not recipient:
        return None

    # Always resolve identity fields from MongoDB when available (single source of truth).
    db_user = None
    if student.get("user_id"):
        db_user = target_db["users"].find_one({"user_id": student["user_id"], "is_deleted": {"$ne": True}})
    if db_user is None:
        db_user = target_db["users"].find_one({"email": recipient, "is_deleted": {"$ne": True}})
    db_stu = None
    uid_lookup = (db_user or {}).get("user_id") or student.get("user_id")
    if uid_lookup:
        db_stu = target_db["student_registrations"].find_one({"user_id": uid_lookup})

    uid = str((db_user or {}).get("user_id") or (db_stu or {}).get("user_id") or student.get("user_id") or "").strip()
    if not uid or uid == "-":
        _LOGGER.warning("Refusing to send registration email without valid database user_id for %s", recipient)
        return None

    name = str((db_stu or {}).get("full_name") or (db_user or {}).get("name") or student.get("full_name") or "Student")
    role = str((db_user or {}).get("role") or student.get("role") or "user")
    status = str((db_stu or {}).get("registration_status") or student.get("registration_status") or "registered")
    root = str(_cfg("APP_BASE_URL", "http://127.0.0.1:5000")).rstrip("/")
    verify_url = f"{root}/verify-email?token={verify_token}" if verify_token else ""

    subject = f"[Smart Campus Shield] Welcome {name} ({uid})"
    verify_line = f"\nVerify your email (expires in 30 min): {verify_url}\n" if verify_url else ""
    text_body = (
        f"Hello {name},\n\n"
        f"Welcome to Smart Campus Shield AI.\n"
        f"Your Student User ID: {uid}\n"
        f"Role: {role}\n"
        f"Registration Status: {status}\n"
        f"Public Portal: {root}/\n"
        f"{verify_line}\n"
        f"Installation Instructions:\n"
        f"1. Download the installer for your OS from the registration confirmation page.\n"
        f"2. Enter your one-time SC_ENROLL_* credential shown on screen during registration.\n"
        f"3. Your workstation will connect automatically to the campus security dashboard.\n"
    )
    verify_html = (
        f'<p><a href="{html.escape(verify_url)}">Verify Email Address</a> (expires in 30 minutes)</p>'
        if verify_url
        else ""
    )
    html_body = f"""<!DOCTYPE html><html lang="en"><body>
      <h2>Welcome to Smart Campus Shield AI</h2>
      <p>Hello {html.escape(name)},</p>
      <ul>
        <li><strong>User ID:</strong> <code>{html.escape(uid)}</code></li>
        <li><strong>Role:</strong> {html.escape(role)}</li>
        <li><strong>Registration Status:</strong> {html.escape(status)}</li>
        <li><strong>Public Portal:</strong> <a href="{html.escape(root)}/">{html.escape(root)}/</a></li>
      </ul>
      {verify_html}
      <p>Install the agent for your OS and activate it with the one-time enrollment credential shown during registration.</p>
    </body></html>"""
    return queue_generic_email(
        recipient=recipient,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        category="student_welcome",
        db=target_db,
        async_send=async_send,
    )


def send_password_reset_email(
    user: dict[str, Any],
    *,
    reset_token: str,
    db: Database | None = None,
    async_send: bool = True,
) -> ObjectId | None:
    """Send a single-use password reset link."""
    root = str(_cfg("APP_BASE_URL", "http://127.0.0.1:5000")).rstrip("/")
    reset_url = f"{root}/reset-password?token={reset_token}"
    name = str(user.get("name") or "User")
    subject = "[Smart Campus Shield] Password Reset Request"
    text_body = (
        f"Hello {name},\n\n"
        f"A password reset was requested for your Smart Campus Shield AI account.\n"
        f"Reset link (single-use, expires in 30 minutes): {reset_url}\n\n"
        f"If you did not request this, you can safely ignore this email.\n"
    )
    html_body = f"""<!DOCTYPE html><html lang="en"><body>
      <h2>Password Reset Request</h2>
      <p>Hello {html.escape(name)},</p>
      <p><a href="{html.escape(reset_url)}">Reset Your Password</a> (single-use, expires in 30 minutes).</p>
      <p>If you did not request this, you can safely ignore this email.</p>
    </body></html>"""
    return queue_generic_email(
        recipient=user["email"],
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        category="password_reset",
        db=db,
        async_send=async_send,
    )


def send_password_changed_confirmation(
    user: dict[str, Any],
    *,
    db: Database | None = None,
    async_send: bool = True,
) -> ObjectId | None:
    """Send confirmation email after password change/reset."""
    name = str(user.get("name") or "User")
    subject = "[Smart Campus Shield] Password Updated"
    text_body = f"Hello {name},\n\nYour Smart Campus Shield AI password was updated successfully.\n"
    html_body = f"<p>Hello {html.escape(name)},</p><p>Your Smart Campus Shield AI password was updated successfully.</p>"
    return queue_generic_email(
        recipient=user["email"],
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        category="password_changed",
        db=db,
        async_send=async_send,
    )


def send_device_registration_email(
    device: dict[str, Any],
    *,
    student: dict[str, Any] | None = None,
    db: Database | None = None,
    async_send: bool = True,
) -> list[ObjectId]:
    """Notify the student (if email exists) and active admins of a newly registered device."""
    target_db = db if db is not None else get_db()
    recipients: set[str] = set()
    if student and student.get("email"):
        recipients.add(str(student["email"]).strip().lower())
    for adm in target_db["users"].find(
        {"role": {"$in": ["super_admin", "college_admin"]}, "is_active": True, "is_deleted": {"$ne": True}},
        {"email": 1},
    ):
        if adm.get("email") and not str(adm["email"]).endswith(".local"):
            recipients.add(str(adm["email"]).strip().lower())

    dev_id = str(device.get("device_id") or "-")
    hostname = str(device.get("hostname") or "-")
    os_name = str(device.get("os_platform") or "-")
    reg_dt = device.get("created_at")
    ts_str = reg_dt.strftime("%Y-%m-%d %H:%M UTC") if isinstance(reg_dt, datetime) else str(reg_dt or "-")
    subject = f"[Smart Campus Shield] Device Registered: {dev_id}"
    text_body = (
        f"Device Registration Confirmation\n"
        f"Device Name: {hostname}\n"
        f"Device ID: {dev_id}\n"
        f"Operating System: {os_name}\n"
        f"Registered At: {ts_str}\n"
    )
    html_body = (
        f"<h3>Device Registered</h3>"
        f"<ul><li><strong>Device Name:</strong> {html.escape(hostname)}</li>"
        f"<li><strong>Device ID:</strong> <code>{html.escape(dev_id)}</code></li>"
        f"<li><strong>OS:</strong> {html.escape(os_name)}</li>"
        f"<li><strong>Date:</strong> {html.escape(ts_str)}</li></ul>"
    )
    ids: list[ObjectId] = []
    for r in recipients:
        jid = queue_generic_email(
            recipient=r,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            category="device_registration",
            db=target_db,
            async_send=async_send,
        )
        if jid:
            ids.append(jid)
    return ids


def send_admin_security_alert(
    event_title: str,
    details_text: str,
    *,
    db: Database | None = None,
    async_send: bool = True,
) -> list[ObjectId]:
    """Notify active administrators of critical security/system events."""
    target_db = db if db is not None else get_db()
    ids: list[ObjectId] = []
    for adm in target_db["users"].find(
        {"role": {"$in": ["super_admin", "college_admin"]}, "is_active": True, "is_deleted": {"$ne": True}},
        {"email": 1},
    ):
        email = str(adm.get("email") or "").strip().lower()
        if not email or email.endswith(".local"):
            continue
        jid = queue_generic_email(
            recipient=email,
            subject=f"[Smart Campus Shield ALERT] {event_title}",
            text_body=f"Security/System Alert: {event_title}\n\n{details_text}\n",
            html_body=f"<h3>{html.escape(event_title)}</h3><p>{html.escape(details_text)}</p>",
            category="admin_security_alert",
            db=target_db,
            async_send=async_send,
        )
        if jid:
            ids.append(jid)
    return ids


def send_timetable_approved_notifications(
    timetable: dict[str, Any],
    *,
    db: Database | None = None,
    async_send: bool = True,
) -> int:
    """Notify assigned faculty members when an administrator approves a timetable."""
    target_db = db if db is not None else get_db()
    entries = list(target_db["timetable_entries"].find({"timetable_id": timetable["_id"]}))
    faculty_ids = {e.get("faculty_id") for e in entries if e.get("faculty_id") is not None}
    if not faculty_ids:
        return 0
    sent_count = 0
    for fac in target_db["faculty"].find({"_id": {"$in": list(faculty_ids)}, "is_active": True}):
        email = str(fac.get("email") or "").strip().lower()
        if not email:
            continue
        fac_entries = [e for e in entries if e.get("faculty_id") == fac["_id"]]
        branch = str(timetable.get("branch") or "-")
        section = str(timetable.get("section") or "-")
        subject = f"[Smart Campus Shield] Confirmed Timetable - {branch} {section}"
        lines = [f"Hello {fac.get('name', 'Faculty')},\n\nAn administrator has confirmed the timetable for {branch} {section}:"]
        for e in fac_entries:
            lines.append(f"- Day {e.get('day_of_week')} {e.get('start_time')}-{e.get('end_time')}: {e.get('subject_code')} (Lab: {e.get('lab_code') or '-'})")
        text_body = "\n".join(lines)
        html_body = "<p>" + html.escape(text_body).replace("\n", "<br/>") + "</p>"
        if queue_generic_email(
            recipient=email,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            category="timetable_confirmed",
            db=target_db,
            async_send=async_send,
        ):
            sent_count += 1
    return sent_count
