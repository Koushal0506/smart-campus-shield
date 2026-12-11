"""CSV bulk user upload validation, duplicate detection, and report generation."""

from __future__ import annotations

import csv
import io
import re
from typing import Any

from app.models.api_credential import create_api_credential
from app.models.user import find_user_by_email, find_user_by_name_ci
from app.security.permissions import VALID_ROLES, normalize_role
from app.security.validators import ValidationError, validate_email
from app.services.audit_service import log_event
from app.services.user_service import _generate_one_time_password, create_user

MAX_CSV_BYTES = 2 * 1024 * 1024  # 2 MB

CSV_TEMPLATE_ROWS: list[list[str]] = [
    ["full_name", "role"],
    ["Koushal Fand", "admin"],
    ["Krishnapal Singh Pawar", "user"],
    ["Palak Soni", "user"],
    ["Krish Makhija", "user"],
    ["Parth Sonare", "user"],
    ["Yashika Gothwal", "user"],
]


def build_csv_template() -> str:
    """Return the downloadable CSV template content."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerows(CSV_TEMPLATE_ROWS)
    return buf.getvalue()


def build_upload_report_csv(result: dict[str, Any]) -> str:
    """Build a downloadable CSV report of successful and failed bulk-upload rows."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["row", "status", "user_id", "full_name", "email", "role", "api_key_prefix", "reason"])
    for item in result.get("successful", []):
        writer.writerow(
            [
                item.get("row", ""),
                "success",
                item.get("user_id", ""),
                item.get("full_name", ""),
                item.get("email", ""),
                item.get("role", ""),
                item.get("api_key_prefix", ""),
                "Created",
            ]
        )
    for item in result.get("failed", []):
        writer.writerow(
            [
                item.get("row", ""),
                "failed",
                "",
                item.get("full_name", ""),
                item.get("email", ""),
                item.get("role", ""),
                "",
                item.get("reason", "Validation failed"),
            ]
        )
    return buf.getvalue()


def _slug_email(full_name: str, existing_check_fn) -> str:
    """Derive a unique institutional placeholder email when CSV omits email."""
    base = re.sub(r"[^a-z0-9]+", ".", full_name.lower()).strip(".") or "user"
    candidate = f"{base}@campus.local"
    suffix = 1
    while existing_check_fn(candidate, include_deleted=True) is not None:
        suffix += 1
        candidate = f"{base}.{suffix}@campus.local"
    return candidate


def process_bulk_user_csv(
    raw_bytes: bytes,
    *,
    filename: str = "",
    generate_api_keys: bool = False,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Parse, validate, and import users from a CSV payload without overwriting existing accounts."""
    if filename and not filename.lower().endswith(".csv"):
        raise ValidationError("Invalid file type. Please upload a .csv file.")
    if not raw_bytes:
        raise ValidationError("Uploaded CSV file is empty.")
    if len(raw_bytes) > MAX_CSV_BYTES:
        raise ValidationError("CSV file exceeds the 2 MB size limit.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError("CSV file must be UTF-8 encoded.") from exc

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValidationError("CSV file is missing a header row.")

    normalized_headers = [str(h or "").strip().lower() for h in reader.fieldnames]
    if "full_name" not in normalized_headers or "role" not in normalized_headers:
        raise ValidationError("CSV must contain 'full_name' and 'role' columns.")

    successful: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    seen_emails: set[str] = set()

    for idx, raw_row in enumerate(reader, start=2):
        row = {str(k or "").strip().lower(): str(v or "").strip() for k, v in raw_row.items()}
        full_name = row.get("full_name", "")
        raw_role = row.get("role", "")
        raw_email = row.get("email", "")

        if not full_name and not raw_role and not raw_email:
            continue

        if len(full_name) < 2 or len(full_name) > 120:
            failed.append(
                {
                    "row": idx,
                    "full_name": full_name,
                    "email": raw_email,
                    "role": raw_role,
                    "reason": "Full name must be between 2 and 120 characters.",
                }
            )
            continue

        norm_role = normalize_role(raw_role)
        if norm_role not in VALID_ROLES:
            failed.append(
                {
                    "row": idx,
                    "full_name": full_name,
                    "email": raw_email,
                    "role": raw_role,
                    "reason": f"Invalid role '{raw_role}'.",
                }
            )
            continue

        name_key = full_name.lower()
        if name_key in seen_names:
            failed.append(
                {
                    "row": idx,
                    "full_name": full_name,
                    "email": raw_email,
                    "role": norm_role,
                    "reason": "Duplicate full_name within CSV.",
                }
            )
            continue

        if raw_email:
            try:
                clean_email = validate_email(raw_email)
            except ValidationError as exc:
                failed.append(
                    {
                        "row": idx,
                        "full_name": full_name,
                        "email": raw_email,
                        "role": norm_role,
                        "reason": str(exc),
                    }
                )
                continue
            if clean_email in seen_emails:
                failed.append(
                    {
                        "row": idx,
                        "full_name": full_name,
                        "email": clean_email,
                        "role": norm_role,
                        "reason": "Duplicate email within CSV.",
                    }
                )
                continue
            if find_user_by_email(clean_email, include_deleted=True) is not None:
                failed.append(
                    {
                        "row": idx,
                        "full_name": full_name,
                        "email": clean_email,
                        "role": norm_role,
                        "reason": "Account with this email already exists (not overwritten).",
                    }
                )
                continue
        else:
            if find_user_by_name_ci(full_name, include_deleted=True) is not None:
                failed.append(
                    {
                        "row": idx,
                        "full_name": full_name,
                        "email": "",
                        "role": norm_role,
                        "reason": "Account with this full name already exists (not overwritten).",
                    }
                )
                continue
            clean_email = _slug_email(full_name, find_user_by_email)

        seen_names.add(name_key)
        seen_emails.add(clean_email)

        try:
            temp_password = _generate_one_time_password()
            created = create_user(
                email=clean_email,
                name=full_name,
                role=norm_role,
                password=temp_password,
                must_change_password=True,
                actor_user=actor_user,
                ip_address=ip_address,
            )
        except (ValidationError, PermissionError) as exc:
            failed.append(
                {
                    "row": idx,
                    "full_name": full_name,
                    "email": clean_email,
                    "role": norm_role,
                    "reason": str(exc),
                }
            )
            continue

        api_key_raw = None
        api_key_prefix = ""
        if generate_api_keys:
            cred, api_key_raw = create_api_credential(
                user_id=created["user_id"],
                label="CSV Bulk Provisioned Key",
                created_by=str(actor_user.get("_id") or ""),
            )
            api_key_prefix = cred["key_prefix"]

        successful.append(
            {
                "row": idx,
                "user_id": created["user_id"],
                "full_name": created["name"],
                "email": created["email"],
                "role": created["role"],
                "api_key_prefix": api_key_prefix,
                "raw_api_key": api_key_raw,
            }
        )

    log_event(
        actor_id=actor_user.get("_id"),
        action="bulk_user_upload",
        target=filename or "csv_upload",
        ip=ip_address,
        outcome="success",
        details={"created_count": len(successful), "failed_count": len(failed)},
    )
    return {
        "total_processed": len(successful) + len(failed),
        "created_count": len(successful),
        "failed_count": len(failed),
        "successful": successful,
        "failed": failed,
    }
