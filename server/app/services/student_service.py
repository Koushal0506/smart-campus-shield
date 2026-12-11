"""Student registration, verification, and device enrollment service."""

from __future__ import annotations

from datetime import datetime, timezone
import re
import secrets
from typing import Any
from flask import current_app, has_app_context
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from app.models.db import get_db
from app.models.device import create_device_record
from app.models.lab import find_lab_by_code
from app.models.student import (
    add_device_to_student,
    create_enrollment_credential,
    find_student_by_email,
    find_student_by_enrollment,
    find_student_by_user_id,
    insert_student_registration,
    revoke_enrollment_credential,
    update_student_fields,
    verify_and_consume_enrollment_credential,
)
from app.models.user import find_user_by_email, find_user_by_user_id, update_user_fields
from app.security.validators import ValidationError, require_string, validate_email
from app.services.audit_service import log_event
from app.services.device_service import _generate_device_id
from app.services.email_service import (
    create_auth_token,
    send_admin_security_alert,
    send_device_registration_email,
    send_student_welcome_and_verification_email,
)
from app.services.lab_service import create_lab
from app.services.user_service import _generate_one_time_password, create_user

_ENROLLMENT_RE = re.compile(r"^[A-Z0-9][A-Z0-9\-/]{2,31}$")

SUPPORTED_OS_CHOICES: tuple[tuple[str, str], ...] = (
    ("windows", "Windows 10 / 11"),
    ("linux", "Linux (Debian / Ubuntu)"),
    ("macos", "macOS (12+)"),
    ("android", "Android"),
    ("ios", "iOS"),
)

_OS_ALIASES: dict[str, str] = {
    "windows": "windows",
    "windows 10": "windows",
    "windows 11": "windows",
    "windows 10 / 11": "windows",
    "win": "windows",
    "linux": "linux",
    "ubuntu": "linux",
    "debian": "linux",
    "macos": "macos",
    "mac": "macos",
    "osx": "macos",
    "android": "android",
    "ios": "ios",
}


def normalize_os_platform(raw_os: Any) -> tuple[str, str]:
    """Normalize OS selection into (canonical_platform, display_label)."""
    raw = require_string(raw_os, "operating_system", min_len=2, max_len=60)
    key = raw.lower()
    canonical = _OS_ALIASES.get(key)
    if canonical is None:
        if "windows" in key:
            canonical = "windows"
        elif "linux" in key or "ubuntu" in key or "debian" in key:
            canonical = "linux"
        elif "mac" in key:
            canonical = "macos"
        elif "android" in key:
            canonical = "android"
        elif "ios" in key:
            canonical = "ios"
        else:
            raise ValidationError(
                "Unsupported operating system selection. Choose Windows, Linux, macOS, Android, or iOS."
            )
    return canonical, raw


def register_student(
    *,
    full_name: Any,
    enrollment_number: Any,
    email: Any = "",
    branch: Any,
    section: Any,
    os_platform: Any,
    consent_accepted: bool,
    ip_address: str | None = None,
    db: Database | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Validate and register a student, returning (student_doc, enroll_cred, raw_token_once)."""
    target_db = db if db is not None else get_db()
    if not consent_accepted:
        raise ValidationError(
            "You must read and accept the Privacy Notice and Monitoring Consent before registering."
        )

    clean_name = require_string(full_name, "full_name", min_len=2, max_len=120)
    clean_enroll = require_string(enrollment_number, "enrollment_number", min_len=3, max_len=32).upper()
    if not _ENROLLMENT_RE.match(clean_enroll):
        raise ValidationError(
            "Student ID / Enrollment Number must be 3-32 alphanumeric characters (dashes/slashes allowed)."
        )

    clean_branch = require_string(branch, "branch", min_len=2, max_len=80).upper()
    clean_section = require_string(section, "section", min_len=1, max_len=32).upper()
    canonical_os, os_display = normalize_os_platform(os_platform)

    clean_email: str | None = None
    if email and str(email).strip():
        clean_email = validate_email(email)

    # Duplicate checks BEFORE allocating SCU-XXXX User ID.
    if find_student_by_enrollment(clean_enroll, db=target_db) is not None:
        raise ValidationError("A student with this Enrollment Number is already registered.")
    if clean_email:
        if find_student_by_email(clean_email, db=target_db) is not None:
            raise ValidationError("A student with this email address is already registered.")
        if find_user_by_email(clean_email, include_deleted=True) is not None:
            raise ValidationError("An account with this email address already exists.")

    account_email = clean_email or f"student.{clean_enroll.lower().replace('/', '-')}@student.campus.local"
    one_time_pw = _generate_one_time_password()
    user_doc = create_user(
        email=account_email,
        name=clean_name,
        role="user",
        password=one_time_pw,
        must_change_password=True,
        ip_address=ip_address,
    )
    user_id = user_doc["user_id"]

    now = datetime.now(timezone.utc)
    student_doc: dict[str, Any] = {
        "user_id": user_id,
        "full_name": clean_name,
        "enrollment_number": clean_enroll,
        "email": clean_email,
        "branch": clean_branch,
        "section": clean_section,
        "os_platform": canonical_os,
        "os_display": os_display,
        "registration_status": "registered",
        "verification_status": "pending_admin_approval",
        "enrollment_status": "pending_device",
        "device_ids": [],
        "is_active": True,
        "consent_accepted": True,
        "consent_accepted_at": now,
        "registered_ip": ip_address,
        "created_at": now,
        "updated_at": now,
    }
    try:
        saved_student = insert_student_registration(student_doc, db=target_db)
    except DuplicateKeyError as exc:
        raise ValidationError("Duplicate student registration detected.") from exc

    cred_doc, raw_enroll_token = create_enrollment_credential(
        user_id=user_id,
        ttl_hours=24,
        max_uses=3,
        created_by="public_registration",
        db=target_db,
    )

    log_event(
        actor_id=user_doc["_id"],
        action="student_registered",
        target=user_id,
        ip=ip_address,
        outcome="success",
        details={
            "enrollment_number": clean_enroll,
            "os_platform": canonical_os,
            "branch": clean_branch,
            "section": clean_section,
        },
    )
    if clean_email:
        verify_tok = create_auth_token(
            purpose="email_verify",
            user_id=user_id,
            email=clean_email,
            ttl_minutes=30,
            db=target_db,
        )
        send_student_welcome_and_verification_email(saved_student, verify_token=verify_tok, db=target_db)
    send_admin_security_alert(
        "New Student Registration",
        f"Student {clean_name} ({user_id}, {clean_enroll}) registered for {clean_branch}-{clean_section} ({canonical_os}).",
        db=target_db,
    )
    return saved_student, cred_doc, raw_enroll_token


def enroll_device_with_credential(
    *,
    enrollment_token: Any,
    hostname: Any,
    os_platform: Any = "",
    lab_code: Any = "GENERAL",
    ip_address: str | None = None,
    db: Database | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Verify SC_ENROLL_* token, register device, and return (device_doc, raw_api_key, student_doc)."""
    target_db = db if db is not None else get_db()
    clean_token = require_string(enrollment_token, "enrollment_token", min_len=10, max_len=128)
    clean_hostname = require_string(hostname, "hostname", min_len=1, max_len=128)
    clean_lab = require_string(lab_code or "GENERAL", "lab_code", min_len=1, max_len=64).upper()
    if has_app_context():
        current_app.logger.info(
            "enroll_device request: prefix=%s... hostname=%s os=%s",
            clean_token[:16],
            clean_hostname,
            os_platform,
        )

    cred = verify_and_consume_enrollment_credential(clean_token, db=target_db)
    if cred is None:
        if has_app_context():
            current_app.logger.warning(
                "enroll_device rejected: prefix=%s... hostname=%s reason=invalid_expired_revoked_or_exhausted",
                clean_token[:16],
                clean_hostname,
            )
        log_event(
            actor_id=None,
            action="device_enroll_failed",
            target=clean_hostname,
            ip=ip_address,
            outcome="failure",
            details={"reason": "invalid_expired_or_exhausted_token"},
        )
        raise PermissionError("Invalid, expired, revoked, or exhausted enrollment credential.")

    is_admin_token = cred.get("token_scope") == "admin_device"
    student = None if is_admin_token else find_student_by_user_id(cred["user_id"], db=target_db)
    if not is_admin_token and (student is None or not student.get("is_active", False)):
        raise PermissionError("Student account is inactive or not found.")

    effective_lab = (cred.get("lab_code") or clean_lab or "GENERAL").upper()
    clean_lab = effective_lab
    target_branch = (cred.get("branch") if is_admin_token else (student or {}).get("branch", "")) or ""
    target_section = (cred.get("section") if is_admin_token else (student or {}).get("section", "")) or ""
    assigned_uid = (cred.get("user_id") if is_admin_token else (student or {}).get("user_id", "")) or ""

    # Ensure target lab exists (auto-create GENERAL fallback lab if needed).
    if find_lab_by_code(clean_lab) is None:
        if clean_lab == "GENERAL":
            create_lab(
                name="GENERAL",
                building="Campus",
                room="Student Devices",
                notes="Default lab for student-enrolled devices.",
                actor_user={"_id": None, "role": "super_admin"},
                ip_address=ip_address,
            )
        else:
            clean_lab = "GENERAL"
            if find_lab_by_code("GENERAL") is None:
                create_lab(
                    name="GENERAL",
                    building="Campus",
                    room="Student Devices",
                    notes="Default lab for student-enrolled devices.",
                    actor_user={"_id": None, "role": "super_admin"},
                    ip_address=ip_address,
                )

    raw_api_key = secrets.token_urlsafe(32)
    device_doc: dict[str, Any] | None = None
    for _ in range(5):
        device_id = _generate_device_id()
        try:
            device_doc = create_device_record(
                device_id=device_id,
                raw_api_key=raw_api_key,
                lab_code=clean_lab,
                hostname=clean_hostname,
                branch=target_branch,
                section=target_section,
                notes=f"Enrolled via {cred['credential_id']} ({os_platform or (student or {}).get('os_platform', 'windows')})",
            )
            break
        except DuplicateKeyError:
            continue

    if device_doc is None:
        raise RuntimeError("Unable to allocate unique device_id.")

    now_enroll = datetime.now(timezone.utc)
    target_db["devices"].update_one(
        {"_id": device_doc["_id"]},
        {
            "$set": {
                "student_user_id": assigned_uid or None,
                "os_platform": str(os_platform or (student or {}).get("os_platform", "windows")).lower(),
                "enrollment_credential_id": cred["credential_id"],
                "enrolled_at": now_enroll,
            }
        },
    )
    updated_student = (
        add_device_to_student(student["user_id"], device_doc["device_id"], db=target_db) or student
        if student is not None
        else {"user_id": assigned_uid or "ADMIN", "full_name": "Admin Enrolled Device", "email": ""}
    )

    log_event(
        actor_id=None,
        action="student_device_enrolled" if not is_admin_token else "admin_device_enrolled",
        target=device_doc["device_id"],
        ip=ip_address,
        outcome="success",
        details={
            "user_id": assigned_uid or None,
            "credential_id": cred["credential_id"],
            "hostname": clean_hostname,
        },
    )
    if has_app_context():
        current_app.logger.info(
            "enroll_device succeeded: credential_id=%s user_id=%s device_id=%s uses=%s/%s",
            cred["credential_id"],
            assigned_uid or "ADMIN",
            device_doc["device_id"],
            cred.get("used_count"),
            cred.get("max_uses"),
        )
    device_doc["os_platform"] = str(os_platform or (student or {}).get("os_platform", "windows")).lower()
    send_device_registration_email(device_doc, student=updated_student if student is not None else None, db=target_db)
    device_doc.pop("api_key_hash", None)
    return device_doc, raw_api_key, updated_student


def set_student_active_status(
    user_id: str,
    *,
    is_active: bool,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Activate or deactivate a student registration and linked user account."""
    updated = update_student_fields(user_id, {"is_active": bool(is_active)})
    if updated is None:
        raise ValidationError("Student registration not found.")
    linked_user = find_user_by_user_id(user_id)
    if linked_user is not None:
        update_user_fields(linked_user["_id"], {"is_active": bool(is_active)})
    log_event(
        actor_id=actor_user.get("_id"),
        action="student_status_changed",
        target=user_id,
        ip=ip_address,
        outcome="success",
        details={"is_active": bool(is_active)},
    )
    return updated


def verify_student_identity(
    user_id: str,
    *,
    verification_status: str,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Administrator approval/rejection of student identity verification."""
    if verification_status not in {"verified", "rejected", "pending_admin_approval"}:
        raise ValidationError("Invalid verification status.")
    updated = update_student_fields(user_id, {"verification_status": verification_status})
    if updated is None:
        raise ValidationError("Student registration not found.")
    log_event(
        actor_id=actor_user.get("_id"),
        action="student_verification_updated",
        target=user_id,
        ip=ip_address,
        outcome="success",
        details={"verification_status": verification_status},
    )
    return updated


def revoke_student_enrollment_credential(
    credential_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Revoke an enrollment credential immediately."""
    revoked = revoke_enrollment_credential(
        credential_id,
        revoked_by=str(actor_user.get("_id") or ""),
    )
    if revoked is None:
        raise ValidationError("Enrollment credential not found or already revoked.")
    log_event(
        actor_id=actor_user.get("_id"),
        action="enrollment_credential_revoked",
        target=revoked.get("user_id"),
        ip=ip_address,
        outcome="success",
        details={"credential_id": credential_id},
    )
    send_admin_security_alert(
        "Enrollment Credential Revoked",
        f"Credential {credential_id} for {revoked.get('user_id')} was revoked.",
    )
    return revoked
