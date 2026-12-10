"""Timetable management, overlap validation, exceptions, and timezone-aware lookup."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone, tzinfo
import os
import re
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from bson import ObjectId
from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.database import Database

from app.models.db import get_db
from app.models.lab import find_lab_by_code
from app.security.validators import ValidationError, require_string, validate_choice
from app.services.audit_service import log_event
from app.services.device_service import get_allowed_branches_and_sections
from app.services.faculty_service import get_faculty_by_id

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")

TIMETABLE_STATUSES: tuple[str, ...] = ("draft", "approved", "archived")
SESSION_TYPES: tuple[str, ...] = ("theory", "practical")
EXCEPTION_TYPES: tuple[str, ...] = ("holiday", "cancellation", "substitution", "batch_exception")
DAY_NAMES: tuple[str, ...] = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def get_college_timezone(tz_name: str | None = None) -> tzinfo:
    """Resolve the configured college timezone (default Asia/Kolkata), with Windows fallback."""
    name = (tz_name or os.environ.get("COLLEGE_TIMEZONE") or "Asia/Kolkata").strip()
    if name.upper() == "UTC":
        return timezone.utc
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        if name == "Asia/Kolkata":
            # Windows Python without tzdata package falls back to fixed IST (+05:30).
            return timezone(timedelta(hours=5, minutes=30), name="Asia/Kolkata")
        raise


def _parse_date_str(value: Any, field_name: str) -> str:
    s = require_string(value, field_name, min_len=10, max_len=10)
    if not _DATE_RE.fullmatch(s):
        raise ValidationError(f"Field '{field_name}' must be YYYY-MM-DD.")
    datetime.fromisoformat(s)
    return s


def _parse_time_str(value: Any, field_name: str) -> str:
    s = require_string(value, field_name, min_len=5, max_len=5)
    if not _TIME_RE.fullmatch(s):
        raise ValidationError(f"Field '{field_name}' must be 24-hour HH:MM.")
    return s


def _dates_overlap(a_start: str, a_end: str, b_start: str, b_end: str) -> bool:
    return a_start <= b_end and b_start <= a_end


def _times_overlap(s1: str, e1: str, s2: str, e2: str) -> bool:
    """Intervals [s1, e1) and [s2, e2) overlap iff s1 < e2 and s2 < e1."""
    return s1 < e2 and s2 < e1


def list_timetables(db: Database | None = None) -> list[dict[str, Any]]:
    """Return all timetables sorted by effective_from descending."""
    target_db = db if db is not None else get_db()
    return list(target_db["timetables"].find({}).sort("created_at", DESCENDING))


def get_timetable_by_id(timetable_id: str | ObjectId, db: Database | None = None) -> dict[str, Any] | None:
    """Find a timetable header by ObjectId or hex string."""
    target_db = db if db is not None else get_db()
    if isinstance(timetable_id, ObjectId):
        oid = timetable_id
    elif isinstance(timetable_id, str) and ObjectId.is_valid(timetable_id):
        oid = ObjectId(timetable_id)
    else:
        return None
    return target_db["timetables"].find_one({"_id": oid})


def create_timetable(
    *,
    branch: Any,
    section: Any,
    academic_term: Any,
    effective_from: Any,
    effective_to: Any,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Create a new draft timetable for a branch and section."""
    target_db = db if db is not None else get_db()
    branches, sections = get_allowed_branches_and_sections()
    clean_branch = validate_choice(branch, branches, "branch")
    clean_section = validate_choice(section, sections, "section")
    clean_term = require_string(academic_term, "academic_term", min_len=2, max_len=64)
    start_d = _parse_date_str(effective_from, "effective_from")
    end_d = _parse_date_str(effective_to, "effective_to")
    if end_d < start_d:
        raise ValidationError("effective_to must be on or after effective_from.")

    now = datetime.now(timezone.utc)
    doc = {
        "branch": clean_branch,
        "section": clean_section,
        "academic_term": clean_term,
        "effective_from": start_d,
        "effective_to": end_d,
        "status": "draft",
        "created_by": actor_user.get("_id"),
        "approved_by": None,
        "approved_at": None,
        "created_at": now,
        "updated_at": now,
    }
    res = target_db["timetables"].insert_one(doc)
    doc["_id"] = res.inserted_id

    log_event(
        actor_id=actor_user.get("_id"),
        action="timetable_created",
        target=f"{clean_branch}-{clean_section}",
        ip=ip_address,
        outcome="success",
        details={"academic_term": clean_term, "status": "draft"},
    )
    return doc


def approve_timetable(
    timetable_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Approve a draft timetable so it becomes eligible for faculty attribution."""
    target_db = db if db is not None else get_db()
    tt = get_timetable_by_id(timetable_id, db=target_db)
    if tt is None:
        raise ValidationError("Timetable not found.")
    now = datetime.now(timezone.utc)
    updated = target_db["timetables"].find_one_and_update(
        {"_id": tt["_id"]},
        {"$set": {"status": "approved", "approved_by": actor_user.get("_id"), "approved_at": now, "updated_at": now}},
        return_document=ReturnDocument.AFTER,
    )
    log_event(
        actor_id=actor_user.get("_id"),
        action="timetable_approved",
        target=str(tt["_id"]),
        ip=ip_address,
        outcome="success",
        details={"branch": tt["branch"], "section": tt["section"]},
    )
    return updated


def archive_timetable(
    timetable_id: str,
    *,
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Archive an existing timetable so it is no longer used for lookups."""
    target_db = db if db is not None else get_db()
    tt = get_timetable_by_id(timetable_id, db=target_db)
    if tt is None:
        raise ValidationError("Timetable not found.")
    now = datetime.now(timezone.utc)
    updated = target_db["timetables"].find_one_and_update(
        {"_id": tt["_id"]},
        {"$set": {"status": "archived", "updated_at": now}},
        return_document=ReturnDocument.AFTER,
    )
    log_event(
        actor_id=actor_user.get("_id"),
        action="timetable_archived",
        target=str(tt["_id"]),
        ip=ip_address,
        outcome="success",
    )
    return updated


def list_entries_for_timetable(timetable_id: str | ObjectId, db: Database | None = None) -> list[dict[str, Any]]:
    """Return entries for a timetable sorted by day_of_week and start_time."""
    target_db = db if db is not None else get_db()
    oid = timetable_id if isinstance(timetable_id, ObjectId) else ObjectId(timetable_id)
    return list(
        target_db["timetable_entries"]
        .find({"timetable_id": oid})
        .sort([("day_of_week", ASCENDING), ("start_time", ASCENDING)])
    )


def add_timetable_entry(
    *,
    timetable_id: str,
    day_of_week: Any,
    start_time: Any,
    end_time: Any,
    subject_code: Any,
    faculty_id: Any,
    session_type: Any,
    lab_code: Any = "",
    batch: Any = "",
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Validate and insert a timetable entry, preventing section, faculty, and lab overlaps."""
    target_db = db if db is not None else get_db()
    tt = get_timetable_by_id(timetable_id, db=target_db)
    if tt is None:
        raise ValidationError("Timetable not found.")

    try:
        dow = int(day_of_week)
    except (TypeError, ValueError) as exc:
        raise ValidationError("day_of_week must be an integer 0..6.") from exc
    if not (0 <= dow <= 6):
        raise ValidationError("day_of_week must be between 0 (Monday) and 6 (Sunday).")

    s_time = _parse_time_str(start_time, "start_time")
    e_time = _parse_time_str(end_time, "end_time")
    if e_time <= s_time:
        raise ValidationError("end_time must be strictly after start_time.")

    clean_subj = require_string(subject_code, "subject_code", min_len=2, max_len=24).upper()
    if target_db["subjects"].find_one({"code": clean_subj}) is None:
        raise ValidationError("Selected subject code does not exist.")

    fac_str = require_string(faculty_id, "faculty_id", min_len=12, max_len=32)
    fac_doc = get_faculty_by_id(fac_str, db=target_db)
    if fac_doc is None or not fac_doc.get("is_active", False):
        raise ValidationError("Selected faculty member does not exist or is inactive.")

    clean_type = validate_choice(session_type, SESSION_TYPES, "session_type")
    clean_lab = require_string(lab_code or "", "lab_code", min_len=0, max_len=64)
    if clean_type == "practical" and not clean_lab:
        raise ValidationError("Practical sessions require a lab.")
    if clean_lab and find_lab_by_code(clean_lab) is None:
        raise ValidationError("Selected lab does not exist.")
    stored_lab = clean_lab or None

    clean_batch = require_string(batch or "", "batch", min_len=0, max_len=20).upper()

    # Check overlaps across all non-archived timetables with overlapping effective dates.
    active_tts = {
        t["_id"]: t
        for t in target_db["timetables"].find({"status": {"$in": ["draft", "approved"]}})
        if _dates_overlap(tt["effective_from"], tt["effective_to"], t["effective_from"], t["effective_to"])
    }
    candidate_entries = target_db["timetable_entries"].find(
        {"timetable_id": {"$in": list(active_tts.keys())}, "day_of_week": dow}
    )

    for existing in candidate_entries:
        if not _times_overlap(s_time, e_time, existing["start_time"], existing["end_time"]):
            continue
        other_tt = active_tts[existing["timetable_id"]]

        # 1. Same section & compatible/overlapping batch check.
        if other_tt["branch"] == tt["branch"] and other_tt["section"] == tt["section"]:
            ex_batch = existing.get("batch") or ""
            if not clean_batch or not ex_batch or clean_batch == ex_batch:
                raise ValidationError(
                    f"Overlaps existing entry for {tt['branch']} {tt['section']} ({existing['start_time']}-{existing['end_time']})."
                )

        # 2. Faculty double-booking check.
        if existing["faculty_id"] == fac_doc["_id"]:
            raise ValidationError(
                f"Faculty {fac_doc['name']} is already booked at {existing['start_time']}-{existing['end_time']}."
            )

        # 3. Lab double-booking check.
        if stored_lab and existing.get("lab_code") == stored_lab:
            raise ValidationError(
                f"Lab {stored_lab} is already booked at {existing['start_time']}-{existing['end_time']}."
            )

    doc = {
        "timetable_id": tt["_id"],
        "branch": tt["branch"],
        "section": tt["section"],
        "day_of_week": dow,
        "start_time": s_time,
        "end_time": e_time,
        "subject_code": clean_subj,
        "faculty_id": fac_doc["_id"],
        "session_type": clean_type,
        "lab_code": stored_lab,
        "batch": clean_batch,
        "created_at": datetime.now(timezone.utc),
    }
    res = target_db["timetable_entries"].insert_one(doc)
    doc["_id"] = res.inserted_id

    log_event(
        actor_id=actor_user.get("_id"),
        action="timetable_entry_added",
        target=str(tt["_id"]),
        ip=ip_address,
        outcome="success",
        details={"day_of_week": dow, "time": f"{s_time}-{e_time}", "subject": clean_subj},
    )
    return doc


def update_timetable_entry(
    *,
    timetable_id: str,
    entry_id: str,
    day_of_week: Any,
    start_time: Any,
    end_time: Any,
    subject_code: Any,
    faculty_id: Any,
    session_type: Any,
    lab_code: Any = "",
    batch: Any = "",
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Edit an existing timetable entry while enforcing all overlap rules."""
    target_db = db if db is not None else get_db()
    tt = get_timetable_by_id(timetable_id, db=target_db)
    if tt is None:
        raise ValidationError("Timetable not found.")
    if not ObjectId.is_valid(entry_id):
        raise ValidationError("Invalid entry_id.")
    entry_oid = ObjectId(entry_id)
    current_entry = target_db["timetable_entries"].find_one({"_id": entry_oid, "timetable_id": tt["_id"]})
    if current_entry is None:
        raise ValidationError("Timetable entry not found.")

    try:
        dow = int(day_of_week)
    except (TypeError, ValueError) as exc:
        raise ValidationError("day_of_week must be an integer 0..6.") from exc
    if not (0 <= dow <= 6):
        raise ValidationError("day_of_week must be between 0 (Monday) and 6 (Sunday).")

    s_time = _parse_time_str(start_time, "start_time")
    e_time = _parse_time_str(end_time, "end_time")
    if e_time <= s_time:
        raise ValidationError("end_time must be strictly after start_time.")

    clean_subj = require_string(subject_code, "subject_code", min_len=2, max_len=24).upper()
    if target_db["subjects"].find_one({"code": clean_subj}) is None:
        raise ValidationError("Selected subject code does not exist.")

    fac_str = require_string(faculty_id, "faculty_id", min_len=12, max_len=32)
    fac_doc = get_faculty_by_id(fac_str, db=target_db)
    if fac_doc is None or not fac_doc.get("is_active", False):
        raise ValidationError("Selected faculty member does not exist or is inactive.")

    clean_type = validate_choice(session_type, SESSION_TYPES, "session_type")
    clean_lab = require_string(lab_code or "", "lab_code", min_len=0, max_len=64)
    if clean_type == "practical" and not clean_lab:
        raise ValidationError("Practical sessions require a lab.")
    if clean_lab and find_lab_by_code(clean_lab) is None:
        raise ValidationError("Selected lab does not exist.")
    stored_lab = clean_lab or None
    clean_batch = require_string(batch or "", "batch", min_len=0, max_len=20).upper()

    active_tts = {
        t["_id"]: t
        for t in target_db["timetables"].find({"status": {"$in": ["draft", "approved"]}})
        if _dates_overlap(tt["effective_from"], tt["effective_to"], t["effective_from"], t["effective_to"])
    }
    candidate_entries = target_db["timetable_entries"].find(
        {
            "timetable_id": {"$in": list(active_tts.keys())},
            "day_of_week": dow,
            "_id": {"$ne": entry_oid},
        }
    )
    for existing in candidate_entries:
        if not _times_overlap(s_time, e_time, existing["start_time"], existing["end_time"]):
            continue
        other_tt = active_tts[existing["timetable_id"]]
        if other_tt["branch"] == tt["branch"] and other_tt["section"] == tt["section"]:
            ex_batch = existing.get("batch") or ""
            if not clean_batch or not ex_batch or clean_batch == ex_batch:
                raise ValidationError(
                    f"Overlaps existing entry for {tt['branch']} {tt['section']} ({existing['start_time']}-{existing['end_time']})."
                )
        if existing["faculty_id"] == fac_doc["_id"]:
            raise ValidationError(
                f"Faculty {fac_doc['name']} is already booked at {existing['start_time']}-{existing['end_time']}."
            )
        if stored_lab and existing.get("lab_code") == stored_lab:
            raise ValidationError(
                f"Lab {stored_lab} is already booked at {existing['start_time']}-{existing['end_time']}."
            )

    updated = target_db["timetable_entries"].find_one_and_update(
        {"_id": entry_oid},
        {
            "$set": {
                "day_of_week": dow,
                "start_time": s_time,
                "end_time": e_time,
                "subject_code": clean_subj,
                "faculty_id": fac_doc["_id"],
                "session_type": clean_type,
                "lab_code": stored_lab,
                "batch": clean_batch,
                "updated_at": datetime.now(timezone.utc),
            }
        },
        return_document=ReturnDocument.AFTER,
    )
    log_event(
        actor_id=actor_user.get("_id"),
        action="timetable_entry_updated",
        target=entry_id,
        ip=ip_address,
        outcome="success",
        details={"day_of_week": dow, "time": f"{s_time}-{e_time}", "subject": clean_subj},
    )
    return updated


def create_exception(
    *,
    exception_type: Any,
    start_date: Any,
    end_date: Any,
    scope: Any = "all",
    branch: Any = "",
    section: Any = "",
    lab_code: Any = "",
    entry_id: Any = "",
    substitute_faculty_id: Any = "",
    batch: Any = "",
    reason: Any = "",
    actor_user: dict[str, Any],
    ip_address: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Create a validated timetable exception (holiday, cancellation, substitution, batch_exception)."""
    target_db = db if db is not None else get_db()
    clean_type = validate_choice(exception_type, EXCEPTION_TYPES, "exception_type")
    s_date = _parse_date_str(start_date, "start_date")
    e_date = _parse_date_str(end_date, "end_date")
    if e_date < s_date:
        raise ValidationError("end_date must be on or after start_date.")

    clean_scope = require_string(scope or "all", "scope", min_len=1, max_len=64)
    clean_branch = require_string(branch or "", "branch", min_len=0, max_len=32)
    clean_section = require_string(section or "", "section", min_len=0, max_len=32)
    clean_lab = require_string(lab_code or "", "lab_code", min_len=0, max_len=64)
    clean_batch = require_string(batch or "", "batch", min_len=0, max_len=20).upper()
    clean_reason = require_string(reason or "", "reason", min_len=0, max_len=200)

    entry_oid: ObjectId | None = None
    if isinstance(entry_id, ObjectId):
        entry_oid = entry_id
    elif isinstance(entry_id, str) and entry_id.strip():
        if not ObjectId.is_valid(entry_id.strip()):
            raise ValidationError("Invalid entry_id.")
        entry_oid = ObjectId(entry_id.strip())

    sub_fac_oid: ObjectId | None = None
    if clean_type == "substitution":
        sub_str = require_string(substitute_faculty_id, "substitute_faculty_id", min_len=12, max_len=32)
        sub_fac = get_faculty_by_id(sub_str, db=target_db)
        if sub_fac is None or not sub_fac.get("is_active", False):
            raise ValidationError("Substitute faculty member not found or inactive.")
        sub_fac_oid = sub_fac["_id"]

    doc = {
        "exception_type": clean_type,
        "start_date": s_date,
        "end_date": e_date,
        "scope": clean_scope,
        "branch": clean_branch,
        "section": clean_section,
        "lab_code": clean_lab,
        "entry_id": entry_oid,
        "substitute_faculty_id": sub_fac_oid,
        "batch": clean_batch,
        "reason": clean_reason,
        "created_by": actor_user.get("_id"),
        "created_at": datetime.now(timezone.utc),
    }
    res = target_db["timetable_exceptions"].insert_one(doc)
    doc["_id"] = res.inserted_id

    log_event(
        actor_id=actor_user.get("_id"),
        action="timetable_exception_created",
        target=clean_type,
        ip=ip_address,
        outcome="success",
        details={"start_date": s_date, "end_date": e_date, "scope": clean_scope},
    )
    return doc


def list_exceptions(db: Database | None = None) -> list[dict[str, Any]]:
    """Return all timetable exceptions ordered by start_date descending."""
    target_db = db if db is not None else get_db()
    return list(target_db["timetable_exceptions"].find({}).sort("start_date", DESCENDING))


def get_active_entry(
    branch: str,
    section: str,
    lab: str | None,
    dt: datetime,
    *,
    tz_name: str | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Resolve the active APPROVED timetable entry at dt with exception priority:
    holiday > cancellation > substitution > normal.
    """
    target_db = db if db is not None else get_db()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    local_dt = dt.astimezone(get_college_timezone(tz_name))
    local_date = local_dt.strftime("%Y-%m-%d")
    dow = local_dt.weekday()
    local_hhmm = local_dt.strftime("%H:%M")

    # 1. Check holiday exceptions first (highest priority).
    holidays = target_db["timetable_exceptions"].find(
        {
            "exception_type": "holiday",
            "start_date": {"$lte": local_date},
            "end_date": {"$gte": local_date},
        }
    )
    for hol in holidays:
        scope = hol.get("scope", "all")
        if (
            scope == "all"
            or (hol.get("branch") == branch and not hol.get("section"))
            or (hol.get("branch") == branch and hol.get("section") == section)
            or (lab and hol.get("lab_code") == lab)
        ):
            return {"status": "holiday", "entry": None, "faculty_id": None, "exception": hol}

    # 2. Look up APPROVED timetables only (draft and archived are strictly ignored).
    approved_tts = list(
        target_db["timetables"].find(
            {
                "branch": branch,
                "section": section,
                "status": "approved",
                "effective_from": {"$lte": local_date},
                "effective_to": {"$gte": local_date},
            }
        )
    )
    if not approved_tts:
        return {"status": "none", "entry": None, "faculty_id": None, "exception": None}

    tt_ids = [t["_id"] for t in approved_tts]
    entry_query: dict[str, Any] = {
        "timetable_id": {"$in": tt_ids},
        "day_of_week": dow,
        "start_time": {"$lte": local_hhmm},
        "end_time": {"$gt": local_hhmm},
    }
    if lab:
        entry_query["$or"] = [{"lab_code": lab}, {"lab_code": None}]

    entry = target_db["timetable_entries"].find_one(entry_query)
    if entry is None:
        return {"status": "none", "entry": None, "faculty_id": None, "exception": None}

    # 3. Check cancellation exceptions.
    cancellations = target_db["timetable_exceptions"].find(
        {
            "exception_type": "cancellation",
            "start_date": {"$lte": local_date},
            "end_date": {"$gte": local_date},
        }
    )
    for can in cancellations:
        if (
            can.get("entry_id") == entry["_id"]
            or (can.get("branch") == branch and can.get("section") == section and not can.get("entry_id"))
        ):
            return {"status": "cancelled", "entry": entry, "faculty_id": None, "exception": can}

    # 4. Check substitution exceptions.
    substitutions = target_db["timetable_exceptions"].find(
        {
            "exception_type": "substitution",
            "start_date": {"$lte": local_date},
            "end_date": {"$gte": local_date},
        }
    )
    for sub in substitutions:
        if sub.get("entry_id") == entry["_id"]:
            return {
                "status": "substituted",
                "entry": entry,
                "faculty_id": sub.get("substitute_faculty_id"),
                "exception": sub,
            }

    # 5. Normal approved entry.
    return {
        "status": "scheduled",
        "entry": entry,
        "faculty_id": entry["faculty_id"],
        "exception": None,
    }
