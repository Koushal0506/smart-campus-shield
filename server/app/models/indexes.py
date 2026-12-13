"""Idempotent MongoDB index creation for all core collections."""

from __future__ import annotations

import os
from flask import current_app, has_app_context
from pymongo import ASCENDING, DESCENDING
from pymongo.database import Database

from app.models.db import get_db


def ensure_indexes(
    db: Database | None = None,
    activity_retention_days: int | None = None,
) -> list[str]:
    """Create all required MongoDB indexes idempotently and return index names."""
    target_db = db if db is not None else get_db()

    if activity_retention_days is None:
        setting_doc = target_db["settings"].find_one({"key": "activity_retention_days"})
        if setting_doc and isinstance(setting_doc.get("value"), int):
            retention_days = setting_doc["value"]
        elif has_app_context():
            retention_days = int(current_app.config.get("ACTIVITY_RETENTION_DAYS", 30))
        else:
            retention_days = int(os.environ.get("ACTIVITY_RETENTION_DAYS", 30))
    else:
        retention_days = int(activity_retention_days)

    if retention_days < 1:
        raise ValueError("ACTIVITY_RETENTION_DAYS must be at least 1 day.")

    activity_ttl_seconds = retention_days * 86400
    created: list[str] = []

    # Users: unique email for login; username is optional/sparse.
    created.append(
        target_db["users"].create_index(
            [("email", ASCENDING)],
            unique=True,
            name="uniq_users_email",
        )
    )
    existing_user_indexes = target_db["users"].index_information()
    if (
        "uniq_users_username" in existing_user_indexes
        and not existing_user_indexes["uniq_users_username"].get("sparse", False)
    ):
        # Upgrade Phase 2 non-sparse username index so multiple users without usernames are allowed.
        target_db["users"].drop_index("uniq_users_username")
    created.append(
        target_db["users"].create_index(
            [("username", ASCENDING)],
            unique=True,
            sparse=True,
            name="uniq_users_username",
        )
    )
    created.append(
        target_db["users"].create_index(
            [("user_id", ASCENDING)],
            unique=True,
            sparse=True,
            name="uniq_users_user_id",
        )
    )

    # Devices: permanent unique device_id used in X-Device-Id headers.
    created.append(
        target_db["devices"].create_index(
            [("device_id", ASCENDING)],
            unique=True,
            name="uniq_devices_device_id",
        )
    )

    # Labs: unique lab code and unique lab name.
    created.append(
        target_db["labs"].create_index(
            [("lab_code", ASCENDING)],
            unique=True,
            name="uniq_labs_lab_code",
        )
    )
    created.append(
        target_db["labs"].create_index(
            [("name", ASCENDING)],
            unique=True,
            name="uniq_labs_name",
        )
    )

    # Activity: fast per-device, per-lab, and per-domain time-range queries + idempotency + TTL.
    created.append(
        target_db["activity"].create_index(
            [("device_id", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_activity_device_ts",
        )
    )
    created.append(
        target_db["activity"].create_index(
            [("lab_code", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_activity_lab_ts",
        )
    )
    created.append(
        target_db["activity"].create_index(
            [("domain", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_activity_domain_ts",
        )
    )
    created.append(
        target_db["activity"].create_index(
            [("idempotency_key", ASCENDING)],
            unique=True,
            sparse=True,
            name="uniq_activity_idempotency",
        )
    )
    existing_act_indexes = target_db["activity"].index_information()
    if (
        "ttl_activity_timestamp" in existing_act_indexes
        and existing_act_indexes["ttl_activity_timestamp"].get("expireAfterSeconds") != activity_ttl_seconds
    ):
        target_db["activity"].drop_index("ttl_activity_timestamp")
    created.append(
        target_db["activity"].create_index(
            [("timestamp", ASCENDING)],
            expireAfterSeconds=activity_ttl_seconds,
            name="ttl_activity_timestamp",
        )
    )

    # Device events: per-device lifecycle and tamper event history.
    created.append(
        target_db["device_events"].create_index(
            [("device_id", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_device_events_device_ts",
        )
    )

    # Detection rules & event deduplication: fast lookup during real-time activity ingest.
    created.append(
        target_db["restricted_domains"].create_index(
            [("domain", ASCENDING)],
            unique=True,
            name="uniq_restricted_domains_domain",
        )
    )
    created.append(
        target_db["restricted_apps"].create_index(
            [("app_name", ASCENDING)],
            unique=True,
            name="uniq_restricted_apps_app",
        )
    )
    created.append(
        target_db["incidents"].create_index(
            [("processed_event_ids", ASCENDING)],
            name="idx_incidents_processed_event_ids",
        )
    )
    created.append(
        target_db["lab_whitelists"].create_index(
            [("lab_code", ASCENDING), ("item_type", ASCENDING), ("value", ASCENDING)],
            unique=True,
            name="uniq_lab_whitelists",
        )
    )

    # Faculty, subjects, timetables, entries, and exceptions.
    created.append(
        target_db["faculty"].create_index(
            [("email", ASCENDING)],
            unique=True,
            name="uniq_faculty_email",
        )
    )
    created.append(
        target_db["subjects"].create_index(
            [("code", ASCENDING)],
            unique=True,
            name="uniq_subjects_code",
        )
    )
    created.append(
        target_db["timetables"].create_index(
            [("branch", ASCENDING), ("section", ASCENDING), ("status", ASCENDING)],
            name="idx_timetables_branch_sec_status",
        )
    )
    created.append(
        target_db["timetable_entries"].create_index(
            [("timetable_id", ASCENDING), ("day_of_week", ASCENDING), ("start_time", ASCENDING)],
            name="idx_tt_entries_tt_day_start",
        )
    )
    created.append(
        target_db["timetable_exceptions"].create_index(
            [("exception_type", ASCENDING), ("start_date", ASCENDING), ("end_date", ASCENDING)],
            name="idx_tt_exceptions_dates",
        )
    )

    # Email logs: duplicate prevention, hourly rate limits, and restart recovery.
    created.append(
        target_db["email_logs"].create_index(
            [("incident_id", ASCENDING), ("recipient", ASCENDING)],
            name="idx_email_logs_inc_recip",
        )
    )
    created.append(
        target_db["email_logs"].create_index(
            [("status", ASCENDING), ("next_attempt_at", ASCENDING)],
            name="idx_email_logs_status_next",
        )
    )

    # Incidents: dashboard filtering by status and recency.
    created.append(
        target_db["incidents"].create_index(
            [("status", ASCENDING), ("created_at", DESCENDING)],
            name="idx_incidents_status_created",
        )
    )

    # Commands: fast agent polling for pending commands that have not expired.
    created.append(
        target_db["commands"].create_index(
            [("device_id", ASCENDING), ("status", ASCENDING), ("expires_at", ASCENDING)],
            name="idx_commands_device_status_exp",
        )
    )

    # Audit logs: ordered chronologically; intentionally no short TTL for accountability.
    created.append(
        target_db["audit_logs"].create_index(
            [("created_at", DESCENDING)],
            name="idx_audit_logs_created_at",
        )
    )
    created.append(
        target_db["audit_logs"].create_index(
            [("action", ASCENDING), ("created_at", DESCENDING)],
            name="idx_audit_logs_action_created",
        )
    )

    # API credentials: unique credential_id and key_hash; fast lookup by user_id and active status.
    created.append(
        target_db["api_credentials"].create_index(
            [("credential_id", ASCENDING)],
            unique=True,
            name="uniq_api_credentials_id",
        )
    )
    created.append(
        target_db["api_credentials"].create_index(
            [("key_hash", ASCENDING)],
            unique=True,
            name="uniq_api_credentials_key_hash",
        )
    )
    created.append(
        target_db["api_credentials"].create_index(
            [("user_id", ASCENDING), ("is_active", ASCENDING)],
            name="idx_api_credentials_user_active",
        )
    )

    # Settings: unique key lookup.
    created.append(
        target_db["settings"].create_index(
            [("key", ASCENDING)],
            unique=True,
            name="uniq_settings_key",
        )
    )

    # Login attempts: rate-limit / lockout lookup with 24-hour automatic cleanup.
    created.append(
        target_db["login_attempts"].create_index(
            [("identifier", ASCENDING), ("timestamp", DESCENDING)],
            name="idx_login_attempts_id_ts",
        )
    )
    created.append(
        target_db["login_attempts"].create_index(
            [("timestamp", ASCENDING)],
            expireAfterSeconds=86400,
            name="ttl_login_attempts_ts",
        )
    )

    # Phase 2: Student registrations, enrollment credentials, software releases, download records.
    created.append(
        target_db["student_registrations"].create_index(
            [("user_id", ASCENDING)],
            unique=True,
            name="uniq_student_reg_user_id",
        )
    )
    created.append(
        target_db["student_registrations"].create_index(
            [("enrollment_number", ASCENDING)],
            unique=True,
            name="uniq_student_reg_enrollment_no",
        )
    )

    # Step 6: Persistent AI model registry & separate AI predictions log.
    created.append(
        target_db["ai_models"].create_index(
            [("version", ASCENDING)],
            unique=True,
            name="uniq_ai_models_version",
        )
    )
    created.append(
        target_db["ai_models"].create_index(
            [("model_type", ASCENDING), ("is_active", ASCENDING)],
            name="idx_ai_models_type_active",
        )
    )
    created.append(
        target_db["ai_predictions"].create_index(
            [("device_id", ASCENDING), ("created_at", DESCENDING)],
            name="idx_ai_predictions_device_ts",
        )
    )
    created.append(
        target_db["student_registrations"].create_index(
            [("email", ASCENDING)],
            unique=True,
            sparse=True,
            name="uniq_student_reg_email",
        )
    )
    created.append(
        target_db["student_registrations"].create_index(
            [("branch", ASCENDING), ("section", ASCENDING), ("os_platform", ASCENDING)],
            name="idx_student_reg_branch_sec_os",
        )
    )

    created.append(
        target_db["enrollment_credentials"].create_index(
            [("credential_id", ASCENDING)],
            unique=True,
            name="uniq_enroll_cred_id",
        )
    )
    created.append(
        target_db["enrollment_credentials"].create_index(
            [("key_hash", ASCENDING)],
            unique=True,
            name="uniq_enroll_cred_key_hash",
        )
    )
    created.append(
        target_db["enrollment_credentials"].create_index(
            [("user_id", ASCENDING), ("is_active", ASCENDING)],
            name="idx_enroll_cred_user_active",
        )
    )

    created.append(
        target_db["software_releases"].create_index(
            [("release_id", ASCENDING)],
            unique=True,
            name="uniq_software_release_id",
        )
    )
    created.append(
        target_db["software_releases"].create_index(
            [("platform", ASCENDING), ("is_active", ASCENDING)],
            name="idx_software_release_platform_active",
        )
    )

    created.append(
        target_db["download_records"].create_index(
            [("downloaded_at", DESCENDING)],
            name="idx_download_records_ts",
        )
    )
    created.append(
        target_db["download_records"].create_index(
            [("user_id", ASCENDING), ("platform", ASCENDING)],
            name="idx_download_records_user_platform",
        )
    )

    # Phase 3: Single-use hashed verification & password-reset tokens with TTL cleanup.
    created.append(
        target_db["auth_tokens"].create_index(
            [("token_hash", ASCENDING)],
            unique=True,
            name="uniq_auth_tokens_hash",
        )
    )
    created.append(
        target_db["auth_tokens"].create_index(
            [("expires_at", ASCENDING)],
            expireAfterSeconds=0,
            name="ttl_auth_tokens_expires",
        )
    )

    return created
