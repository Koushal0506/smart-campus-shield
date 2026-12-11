"""Development/presentation-only demo data seeder and cleaner.

Safety invariants:
- CLI-only (`flask seed-demo`, `flask clear-demo`, `flask demo-status`).
- Refuses to run in production or on non-dev/demo/test databases unless explicitly overridden.
- Generates strong per-user passwords at runtime via `secrets` (never hardcoded).
- Every demo document carries `is_demo: True` and `demo_batch_id` so `clear-demo` never touches real data.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import random
import secrets
import string
from typing import Any
import uuid

from flask import current_app, has_app_context
from pymongo.database import Database

from app.models.db import get_db
from app.models.device import flag_device_tamper, update_device_fields
from app.security.validators import ValidationError, validate_email
from app.services.agent_service import (
    process_agent_event,
    record_command_result,
    store_activity_samples,
    validate_activity_samples,
)
from app.services.audit_service import log_event
from app.services.command_service import expire_pending_commands, issue_command
from app.services.detection_service import (
    add_lab_whitelist,
    process_activity_batch,
    seed_restricted_rules,
)
from app.services.device_service import register_device
from app.services.email_service import is_smtp_configured
from app.services.faculty_service import create_faculty, create_subject
from app.services.incident_service import transition_incident_status
from app.services.lab_service import create_lab
from app.services.timetable_service import (
    add_timetable_entry,
    approve_timetable,
    create_exception,
    create_timetable,
    get_college_timezone,
)
from app.services.user_service import create_user, validate_password_policy

# All collections that may contain demo documents.
DEMO_COLLECTIONS: tuple[str, ...] = (
    "activity",
    "ai_review_queue",
    "audit_logs",
    "commands",
    "device_events",
    "device_streaks",
    "devices",
    "email_logs",
    "faculty",
    "incidents",
    "lab_whitelists",
    "labs",
    "login_attempts",
    "ocr_jobs",
    "restricted_apps",
    "restricted_domains",
    "settings",
    "subjects",
    "timetable_entries",
    "timetable_exceptions",
    "timetables",
    "training_samples",
    "users",
)

_ALLOWED_DB_SUFFIXES: tuple[str, ...] = ("_dev", "_demo", "_test")
_DEFAULT_CREDENTIALS_FILE = Path(__file__).resolve().parent.parent.parent / "demo_credentials.txt"


class DemoSafetyError(RuntimeError):
    """Raised when demo seeding/clearing violates environment safety rules."""


def assert_demo_environment_safe(
    *,
    allow_non_standard_db: bool = False,
    db: Database | None = None,
) -> str:
    """Refuse execution in production or on non-dev/demo/test databases."""
    flask_env = os.environ.get("FLASK_ENV", "").strip().lower()
    in_prod_cfg = has_app_context() and bool(current_app.config.get("FAIL_FAST_ON_DB_ERROR", False))
    if flask_env == "production" or in_prod_cfg:
        raise DemoSafetyError(
            "REFUSED: Demo commands cannot run in production configuration."
        )

    target_db = db if db is not None else get_db()
    db_name = str(target_db.name or "").strip()
    if not db_name.lower().endswith(_ALLOWED_DB_SUFFIXES) and not allow_non_standard_db:
        raise DemoSafetyError(
            f"REFUSED: Database '{db_name}' does not end with {_ALLOWED_DB_SUFFIXES}. "
            "Pass --i-understand-this-is-not-production to override in a non-production environment."
        )
    return db_name


def has_demo_data(db: Database | None = None) -> bool:
    """Return True if any core collection currently contains `is_demo: True` documents."""
    try:
        target_db = db if db is not None else get_db()
        for col in ("users", "devices", "labs", "incidents"):
            if target_db[col].find_one({"is_demo": True}, {"_id": 1}) is not None:
                return True
        return False
    except Exception:
        return False


def get_demo_status(db: Database | None = None) -> dict[str, Any]:
    """Return per-collection counts of `is_demo: True` documents."""
    target_db = db if db is not None else get_db()
    counts: dict[str, int] = {}
    total = 0
    for col in DEMO_COLLECTIONS:
        cnt = target_db[col].count_documents({"is_demo": True})
        if cnt > 0:
            counts[col] = cnt
            total += cnt
    return {"present": total > 0, "total": total, "counts": counts}


def _generate_strong_password(length: int = 16) -> str:
    """Generate a random strong password satisfying Phase 3 complexity rules."""
    uppers = string.ascii_uppercase
    lowers = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*-_=+"
    all_chars = uppers + lowers + digits + symbols
    chars = [
        secrets.choice(uppers),
        secrets.choice(lowers),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    chars.extend(secrets.choice(all_chars) for _ in range(max(12, length) - 4))
    # Shuffle using SystemRandom so ordering is unpredictable.
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _tag_demo(db: Database, collection: str, query: dict[str, Any], batch_id: str) -> None:
    """Stamp `is_demo: True` and `demo_batch_id` onto newly created demo documents."""
    db[collection].update_many(query, {"$set": {"is_demo": True, "demo_batch_id": batch_id}})


def clear_demo_data(
    *,
    batch_id: str | None = None,
    allow_non_standard_db: bool = False,
    db: Database | None = None,
) -> dict[str, Any]:
    """Delete ONLY documents with `is_demo: True` across all collections."""
    target_db = db if db is not None else get_db()
    assert_demo_environment_safe(allow_non_standard_db=allow_non_standard_db, db=target_db)

    filt: dict[str, Any] = {"is_demo": True}
    if batch_id:
        filt["demo_batch_id"] = batch_id.strip()

    deleted_counts: dict[str, int] = {}
    total_deleted = 0
    for col in DEMO_COLLECTIONS:
        res = target_db[col].delete_many(filt)
        if res.deleted_count > 0:
            deleted_counts[col] = int(res.deleted_count)
            total_deleted += int(res.deleted_count)

    log_event(
        actor_id=None,
        action="demo_cleared",
        target=batch_id or "all_demo_batches",
        ip="cli",
        outcome="success",
        details={"total_deleted": total_deleted, "collections": deleted_counts},
    )
    return {"total_deleted": total_deleted, "counts": deleted_counts}


def _ingest_scenario_samples(
    *,
    device: dict[str, Any],
    raw_samples: list[dict[str, Any]],
    batch_id: str,
    db: Database,
) -> list[dict[str, Any]]:
    """Run synthetic samples through the real Agent API validation, storage, and detection pipeline."""
    cleaned = validate_activity_samples({"samples": raw_samples}, device)
    store_activity_samples(cleaned)
    keys = [s["idempotency_key"] for s in cleaned]
    _tag_demo(db, "activity", {"idempotency_key": {"$in": keys}}, batch_id)
    created_incidents = process_activity_batch(cleaned, db=db)
    if created_incidents:
        inc_ids = [inc["_id"] for inc in created_incidents]
        _tag_demo(db, "incidents", {"_id": {"$in": inc_ids}}, batch_id)
        _tag_demo(db, "email_logs", {"incident_id": {"$in": inc_ids}}, batch_id)
    return created_incidents


def seed_demo_data(
    *,
    reset: bool = False,
    shared_password: str | None = None,
    faculty_email_override: str | None = None,
    seed: int | None = None,
    allow_non_standard_db: bool = False,
    credentials_path: Path | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Populate a dev/demo database with clearly labelled demo records via real services."""
    target_db = db if db is not None else get_db()
    db_name = assert_demo_environment_safe(allow_non_standard_db=allow_non_standard_db, db=target_db)

    if has_demo_data(target_db):
        if not reset:
            raise DemoSafetyError(
                "Demo data already present; run 'flask clear-demo' first or pass --reset."
            )
        clear_demo_data(allow_non_standard_db=allow_non_standard_db, db=target_db)

    if shared_password is not None:
        validate_password_policy(shared_password)

    mapped_faculty_email: str | None = None
    if faculty_email_override:
        mapped_faculty_email = validate_email(faculty_email_override, "faculty_email")

    rng = random.Random(seed)
    batch_id = f"demo-{uuid.uuid4().hex[:12]}"
    seed_started_at = datetime.now(timezone.utc)
    warnings: list[str] = []

    if is_smtp_configured() and not mapped_faculty_email:
        warnings.append(
            "SMTP is configured, but no --faculty-email was provided; incident emails to "
            "@demo.invalid addresses will fail or be skipped."
        )

    # 1. Create Demo Labs first so lab_admin users can be scoped to them.
    bootstrap_actor = {"_id": None, "email": "cli-demo-seeder@demo.invalid", "role": "super_admin"}
    lab_specs = [
        ("Demo Lab A", "Block A", "101", "Demo Computer Science Lab"),
        ("Demo Lab B", "Block B", "202", "Demo Electronics & IoT Lab"),
        ("Demo Lab C", "Block C", "303", "Demo Mechanical CAD Lab"),
    ]
    labs: list[dict[str, Any]] = []
    for name, bld, room, notes in lab_specs:
        lab = create_lab(
            name=name, building=bld, room=room, notes=notes,
            actor_user=bootstrap_actor, ip_address="cli",
        )
        _tag_demo(target_db, "labs", {"_id": lab["_id"]}, batch_id)
        labs.append(lab)

    # 2. Create Demo Users (1 super_admin, 1 college_admin, 4 faculty, 2 lab_admin).
    user_specs = [
        ("superadmin@demo.invalid", "Demo Super Admin", "super_admin", []),
        ("collegeadmin@demo.invalid", "Demo College Admin", "college_admin", []),
        (mapped_faculty_email or "faculty1@demo.invalid", "Dr. Aarav Sharma (Demo)", "faculty", [labs[0]["lab_code"]]),
        ("faculty2@demo.invalid", "Prof. Meera Nair (Demo)", "faculty", [labs[0]["lab_code"], labs[1]["lab_code"]]),
        ("faculty3@demo.invalid", "Dr. Vikram Rao (Demo)", "faculty", [labs[1]["lab_code"]]),
        ("faculty4@demo.invalid", "Prof. Sneha Iyer (Demo)", "faculty", [labs[2]["lab_code"]]),
        ("labadmin1@demo.invalid", "Rohan Verma (Demo)", "lab_admin", [labs[0]["lab_code"]]),
        ("labadmin2@demo.invalid", "Kavita Joshi (Demo)", "lab_admin", [labs[1]["lab_code"], labs[2]["lab_code"]]),
    ]
    user_credentials: list[dict[str, str]] = []
    users_by_email: dict[str, dict[str, Any]] = {}
    faculty_users: list[dict[str, Any]] = []

    for email, name, role, assigned_labs in user_specs:
        pw = shared_password if shared_password is not None else _generate_strong_password()
        u = create_user(
            email=email,
            name=name,
            role=role,
            password=pw,
            assigned_labs=assigned_labs,
            must_change_password=False,
            actor_user=bootstrap_actor,
            ip_address="cli",
        )
        _tag_demo(target_db, "users", {"_id": u["_id"]}, batch_id)
        users_by_email[u["email"]] = u
        if role == "faculty":
            faculty_users.append(u)
        user_credentials.append({"role": role, "name": name, "email": u["email"], "password": pw})

    demo_super_admin = users_by_email["superadmin@demo.invalid"]

    # 3. Register 12 Demo Devices across the 3 labs/branches/sections.
    device_specs = [
        ("DEMO-LABA-PC01", labs[0]["lab_code"], "CSE", "A"),
        ("DEMO-LABA-PC02", labs[0]["lab_code"], "CSE", "A"),
        ("DEMO-LABA-PC03", labs[0]["lab_code"], "CSE", "B"),
        ("DEMO-LABA-PC04", labs[0]["lab_code"], "CSE", "B"),
        ("DEMO-LABB-PC01", labs[1]["lab_code"], "ECE", "A"),
        ("DEMO-LABB-PC02", labs[1]["lab_code"], "ECE", "A"),
        ("DEMO-LABB-PC03", labs[1]["lab_code"], "ECE", "B"),
        ("DEMO-LABB-PC04", labs[1]["lab_code"], "ECE", "B"),
        ("DEMO-LABC-PC01", labs[2]["lab_code"], "MECH", "A"),
        ("DEMO-LABC-PC02", labs[2]["lab_code"], "MECH", "A"),
        ("DEMO-LABC-PC03", labs[2]["lab_code"], "MECH", "B"),
        ("DEMO-LABC-PC04", labs[2]["lab_code"], "MECH", "B"),
    ]
    devices: list[dict[str, Any]] = []
    printable_devices: list[dict[str, str]] = []
    now_utc = datetime.now(timezone.utc)

    for idx, (hostname, lab_code, branch, section) in enumerate(device_specs):
        dev, raw_key = register_device(
            hostname=hostname,
            lab_code=lab_code,
            branch=branch,
            section=section,
            notes="Demo workstation (seeded)",
            actor_user=demo_super_admin,
            ip_address="cli",
        )
        _tag_demo(target_db, "devices", {"_id": dev["_id"]}, batch_id)
        if idx < 3:
            printable_devices.append(
                {
                    "device_id": dev["device_id"],
                    "hostname": hostname,
                    "lab_code": lab_code,
                    "api_key": raw_key,
                }
            )
        # Set realistic relative last_seen_at / version / tamper variety.
        if idx < 4:
            update_device_fields(
                dev["device_id"],
                {
                    "last_seen_at": now_utc - timedelta(seconds=5),
                    "hostname_reported": hostname,
                    "ip_address": f"10.10.{idx + 1}.15",
                    "agent_version": "1.0.0",
                },
            )
        elif idx == 4:
            update_device_fields(
                dev["device_id"],
                {
                    "last_seen_at": now_utc - timedelta(minutes=25),
                    "hostname_reported": hostname,
                    "ip_address": "10.10.2.21",
                    "agent_version": "0.1.0",  # outdated_version health state
                },
            )
        elif idx == 5:
            update_device_fields(
                dev["device_id"],
                {
                    "last_seen_at": now_utc - timedelta(minutes=15),
                    "hostname_reported": hostname,
                    "ip_address": "10.10.2.22",
                    "agent_version": "1.0.0",
                },
            )
            process_agent_event(
                dev,
                {
                    "type": "tamper_suspected",
                    "detail": "Demo tamper flag: tray process stopped unexpectedly",
                    "timestamp": (now_utc - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                },
            )
            _tag_demo(target_db, "device_events", {"device_id": dev["device_id"]}, batch_id)
        else:
            offset_mins = rng.randint(20, 240)
            update_device_fields(
                dev["device_id"],
                {
                    "last_seen_at": now_utc - timedelta(minutes=offset_mins),
                    "hostname_reported": hostname,
                    "ip_address": f"10.10.3.{10 + idx}",
                    "agent_version": "1.0.0",
                },
            )
        refreshed = target_db["devices"].find_one({"_id": dev["_id"]})
        devices.append(refreshed or dev)

    # 4. Faculty master records, 8 subjects, approved timetables & exceptions.
    depts = ["CSE", "CSE", "ECE", "MECH"]
    faculty_records: list[dict[str, Any]] = []
    for fu, dept in zip(faculty_users, depts):
        fac = create_faculty(
            name=fu["name"],
            email=fu["email"],
            department=dept,
            user_id=str(fu["_id"]),
            actor_user=demo_super_admin,
            ip_address="cli",
            db=target_db,
        )
        _tag_demo(target_db, "faculty", {"_id": fac["_id"]}, batch_id)
        faculty_records.append(fac)

    subject_specs = [
        ("CS801", "Cyber Security Lab (Demo)", "practical"),
        ("CS802", "Computer Networks (Demo)", "theory"),
        ("CS803", "Operating Systems (Demo)", "both"),
        ("EC801", "Embedded Systems Lab (Demo)", "practical"),
        ("EC802", "Digital Signal Processing (Demo)", "theory"),
        ("ME801", "CAD/CAM Lab (Demo)", "practical"),
        ("ME802", "Thermodynamics (Demo)", "theory"),
        ("CS804", "Cloud & DevOps (Demo)", "both"),
    ]
    for code, sname, stype in subject_specs:
        sub = create_subject(
            code=code, name=sname, subject_type=stype,
            actor_user=demo_super_admin, ip_address="cli", db=target_db,
        )
        _tag_demo(target_db, "subjects", {"_id": sub["_id"]}, batch_id)

    tz = get_college_timezone()
    local_now = now_utc.astimezone(tz)
    today_str = local_now.strftime("%Y-%m-%d")
    tomorrow_str = (local_now + timedelta(days=1)).strftime("%Y-%m-%d")
    next_week_str = (local_now + timedelta(days=7)).strftime("%Y-%m-%d")
    eff_from = (local_now - timedelta(days=7)).strftime("%Y-%m-%d")
    eff_to = (local_now + timedelta(days=60)).strftime("%Y-%m-%d")
    today_dow = local_now.weekday()
    other_dow = (today_dow + 1) % 7

    # Compute a non-wrapping [start_time, end_time] window covering local_now.
    win_start_dt = local_now - timedelta(minutes=30)
    win_end_dt = local_now + timedelta(minutes=60)
    if win_start_dt.date() != local_now.date():
        start_hhmm, end_hhmm = "00:00", "01:30"
    elif win_end_dt.date() != local_now.date():
        start_hhmm, end_hhmm = "22:00", "23:55"
    else:
        start_hhmm = win_start_dt.strftime("%H:%M")
        end_hhmm = win_end_dt.strftime("%H:%M")

    # Non-overlapping slots for sections: CSE/A, CSE/B, ECE/A, MECH/A.
    # Use staggered lab/faculty assignments so no lab or faculty is double-booked.
    section_plans = [
        ("CSE", "A", "CS801", faculty_records[0], labs[0]["lab_code"], start_hhmm, end_hhmm),
        ("CSE", "B", "CS803", faculty_records[1], labs[1]["lab_code"], start_hhmm, end_hhmm),
        ("ECE", "A", "EC801", faculty_records[2], labs[2]["lab_code"], start_hhmm, end_hhmm),
        ("MECH", "A", "ME801", faculty_records[3], labs[2]["lab_code"], "09:00", "10:00"),
    ]
    created_entries: list[dict[str, Any]] = []
    for sec_idx, (branch, section, subj_code, fac_rec, lab_code, s_time, e_time) in enumerate(section_plans):
        tt = create_timetable(
            branch=branch, section=section, academic_term="2026-DEMO",
            effective_from=eff_from, effective_to=eff_to,
            actor_user=demo_super_admin, ip_address="cli", db=target_db,
        )
        _tag_demo(target_db, "timetables", {"_id": tt["_id"]}, batch_id)

        e1 = add_timetable_entry(
            timetable_id=str(tt["_id"]), day_of_week=today_dow,
            start_time=s_time, end_time=e_time, subject_code=subj_code,
            faculty_id=str(fac_rec["_id"]), session_type="practical",
            lab_code=lab_code, actor_user=demo_super_admin, ip_address="cli", db=target_db,
        )
        other_s = f"{10 + sec_idx * 2:02d}:00"
        other_e = f"{11 + sec_idx * 2:02d}:30"
        e2 = add_timetable_entry(
            timetable_id=str(tt["_id"]), day_of_week=other_dow,
            start_time=other_s, end_time=other_e, subject_code=subj_code,
            faculty_id=str(fac_rec["_id"]), session_type="practical",
            lab_code=lab_code, actor_user=demo_super_admin, ip_address="cli", db=target_db,
        )
        _tag_demo(target_db, "timetable_entries", {"_id": {"$in": [e1["_id"], e2["_id"]]}}, batch_id)
        created_entries.append(e1)
        approve_timetable(str(tt["_id"]), actor_user=demo_super_admin, ip_address="cli", db=target_db)

    # Exceptions: 1 substitution (CSE/B today), 1 cancellation (tomorrow), 1 holiday (next week).
    exc_sub = create_exception(
        exception_type="substitution", start_date=today_str, end_date=today_str,
        scope="entry", branch="CSE", section="B", lab_code=labs[1]["lab_code"],
        entry_id=str(created_entries[1]["_id"]),
        substitute_faculty_id=str(faculty_records[0]["_id"]),
        reason="Demo faculty substitution", actor_user=demo_super_admin, ip_address="cli", db=target_db,
    )
    exc_can = create_exception(
        exception_type="cancellation", start_date=tomorrow_str, end_date=tomorrow_str,
        scope="section", branch="ECE", section="A",
        reason="Demo seminar cancellation", actor_user=demo_super_admin, ip_address="cli", db=target_db,
    )
    exc_hol = create_exception(
        exception_type="holiday", start_date=next_week_str, end_date=next_week_str,
        scope="all", reason="Demo Institutional Holiday",
        actor_user=demo_super_admin, ip_address="cli", db=target_db,
    )
    _tag_demo(
        target_db,
        "timetable_exceptions",
        {"_id": {"$in": [exc_sub["_id"], exc_can["_id"], exc_hol["_id"]]}},
        batch_id,
    )

    # 5. Detection rules + 1 demo lab whitelist.
    seed_restricted_rules(target_db)
    add_lab_whitelist(labs[0]["lab_code"], "domain", "github.com", subject="CS801", db=target_db)
    _tag_demo(
        target_db,
        "lab_whitelists",
        {"lab_code": labs[0]["lab_code"], "value": "github.com"},
        batch_id,
    )

    game_rule = target_db["restricted_apps"].find_one({"category": "game"})
    game_app = game_rule["app_name"] if game_rule else "valorant.exe"
    social_rule = target_db["restricted_domains"].find_one({"category": "social"})
    social_dom = social_rule["domain"] if social_rule else "instagram.com"
    vpn_rule = target_db["restricted_domains"].find_one({"category": "proxy_vpn"})
    vpn_dom = vpn_rule["domain"] if vpn_rule else "nordvpn.com"

    # 6. Synthetic activity scenarios through the REAL ingest + detection pipeline.
    # Pick timestamps within the active window (or 02:00 local for off-hours) over the last 7 days.
    def _make_samples(base_dt: datetime, count: int, app: str, title: str, dom: str | None) -> list[dict[str, Any]]:
        return [
            {
                "timestamp": (base_dt + timedelta(seconds=i * 10)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "app_name": app,
                "window_title": title,
                "domain": dom,
                "url": f"https://{dom}/" if dom else None,
                "interval_seconds": 10,
            }
            for i in range(count)
        ]

    scenario_results: list[dict[str, Any]] = []
    all_demo_incidents: list[dict[str, Any]] = []

    # 3 continuous game scenarios >= 150s -> 1 incident each.
    for idx, dev_idx in enumerate((0, 2, 4)):
        t_start = now_utc - timedelta(minutes=5)
        s = _make_samples(t_start, 15, game_app, f"Demo Game Session {idx + 1}", None)
        created = _ingest_scenario_samples(device=devices[dev_idx], raw_samples=s, batch_id=batch_id, db=target_db)
        all_demo_incidents.extend(created)
        scenario_results.append({"scenario": f"game_150s_{idx + 1}", "expected": 1, "actual": len(created)})

    # 1 game scenario of 100s -> creates 1 incident immediately (no 2-minute wait).
    s_100 = _make_samples(now_utc - timedelta(minutes=10), 10, game_app, "Short Game Burst 100s", None)
    created_100 = _ingest_scenario_samples(device=devices[1], raw_samples=s_100, batch_id=batch_id, db=target_db)
    all_demo_incidents.extend(created_100)
    scenario_results.append({"scenario": "game_100s_immediate", "expected": 1, "actual": len(created_100)})

    # 1 social-media scenario (150s).
    s_soc = _make_samples(now_utc - timedelta(minutes=8), 15, "chrome.exe", "Social Feed", social_dom)
    created_soc = _ingest_scenario_samples(device=devices[5], raw_samples=s_soc, batch_id=batch_id, db=target_db)
    all_demo_incidents.extend(created_soc)
    scenario_results.append({"scenario": "social_150s", "expected": 1, "actual": len(created_soc)})

    # 1 off-hours scenario (02:00 local time yesterday).
    off_local = (local_now - timedelta(days=1)).replace(hour=2, minute=0, second=0, microsecond=0)
    s_off = _make_samples(off_local.astimezone(timezone.utc), 15, game_app, "Off-Hours Session", None)
    created_off = _ingest_scenario_samples(device=devices[6], raw_samples=s_off, batch_id=batch_id, db=target_db)
    all_demo_incidents.extend(created_off)
    scenario_results.append({"scenario": "off_hours_150s", "expected": 1, "actual": len(created_off)})

    # 1 proxy/VPN scenario (150s).
    s_vpn = _make_samples(now_utc - timedelta(minutes=12), 15, "chrome.exe", "VPN Portal", vpn_dom)
    created_vpn = _ingest_scenario_samples(device=devices[8], raw_samples=s_vpn, batch_id=batch_id, db=target_db)
    all_demo_incidents.extend(created_vpn)
    scenario_results.append({"scenario": "proxy_vpn_150s", "expected": 1, "actual": len(created_vpn)})

    # Safe educational activity over the last 7 days.
    for day_offset in range(7):
        safe_dt = now_utc - timedelta(days=day_offset, hours=2)
        safe_samples = _make_samples(safe_dt, 3, "code.exe", "main.py - Visual Studio Code", None) + _make_samples(
            safe_dt + timedelta(minutes=5), 3, "chrome.exe", "Python 3.12 Documentation", "docs.python.org"
        )
        _ingest_scenario_samples(device=devices[day_offset % len(devices)], raw_samples=safe_samples, batch_id=batch_id, db=target_db)

    # 7. Incident lifecycle variety via real transition_incident_status().
    if len(all_demo_incidents) >= 4:
        transition_incident_status(
            str(all_demo_incidents[1]["_id"]),
            new_status="acknowledged",
            resolution_notes="Demo: Faculty acknowledged alert.",
            actor_user=demo_super_admin,
            ip_address="cli",
            db=target_db,
        )
        transition_incident_status(
            str(all_demo_incidents[2]["_id"]),
            new_status="resolved",
            resolution_notes="Demo: Student closed game after verbal warning.",
            force=True,
            actor_user=demo_super_admin,
            ip_address="cli",
            db=target_db,
        )
        transition_incident_status(
            str(all_demo_incidents[3]["_id"]),
            new_status="false_positive",
            resolution_notes="Demo: Approved lab demonstration tool.",
            actor_user=demo_super_admin,
            ip_address="cli",
            db=target_db,
        )

    # 8. Demo commands (done & expired) via real command_service.
    c1 = issue_command(
        device_id=devices[0]["device_id"],
        command_type="warn",
        raw_params={"message": "Demo warning: Please close restricted game."},
        incident_id=all_demo_incidents[0]["_id"] if all_demo_incidents else None,
        actor_user=demo_super_admin,
        ip_address="cli",
        db=target_db,
    )
    record_command_result(devices[0]["device_id"], c1["command_id"], {"status": "done", "detail": "Demo toast displayed"})

    c2 = issue_command(
        device_id=devices[2]["device_id"],
        command_type="lock",
        raw_params={"duration_minutes": 5},
        actor_user=demo_super_admin,
        ip_address="cli",
        db=target_db,
    )
    record_command_result(devices[2]["device_id"], c2["command_id"], {"status": "done", "detail": "Demo lock completed"})

    c3 = issue_command(
        device_id=devices[3]["device_id"],
        command_type="unlock",
        raw_params={},
        actor_user=demo_super_admin,
        ip_address="cli",
        db=target_db,
    )
    target_db["commands"].update_one(
        {"_id": c3["_id"]},
        {"$set": {"expires_at": now_utc - timedelta(minutes=5)}},
    )
    expire_pending_commands(db=target_db, now=now_utc)
    _tag_demo(target_db, "commands", {"_id": {"$in": [c1["_id"], c2["_id"], c3["_id"]]}}, batch_id)

    # Tag all audit_logs generated during this seed run.
    _tag_demo(target_db, "audit_logs", {"timestamp": {"$gte": seed_started_at}, "is_demo": {"$ne": True}}, batch_id)

    log_event(
        actor_id=demo_super_admin["_id"],
        action="demo_seeded",
        target=batch_id,
        ip="cli",
        outcome="success",
        details={"db": db_name, "scenarios": scenario_results},
    )
    _tag_demo(target_db, "audit_logs", {"action": "demo_seeded", "target": batch_id}, batch_id)

    # 9. Write credentials once to git-ignored file.
    cred_file = credentials_path or _DEFAULT_CREDENTIALS_FILE
    lines = [
        "SMART CAMPUS SHIELD AI — EPHEMERAL DEMO CREDENTIALS (DO NOT COMMIT)",
        f"Batch ID: {batch_id}",
        f"Database: {db_name}",
        f"Generated (UTC): {now_utc.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "=== DEMO USERS ===",
    ]
    for uc in user_credentials:
        lines.append(f"[{uc['role']}] {uc['name']} | email={uc['email']} | password={uc['password']}")
    lines.extend(["", "=== FIRST 3 DEMO DEVICES (FOR agent_simulator.py) ==="])
    for pd in printable_devices:
        lines.append(
            f"{pd['hostname']} ({pd['lab_code']}) | device_id={pd['device_id']} | api_key={pd['api_key']}"
        )
    lines.extend(
        [
            "",
            "NOTE: Online device status expires naturally after 30 seconds unless agent_simulator.py runs.",
            "Delete this file after your demonstration and run `flask clear-demo` to remove demo data.",
        ]
    )
    cred_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "batch_id": batch_id,
        "db_name": db_name,
        "credentials_file": str(cred_file),
        "users": user_credentials,
        "printable_devices": printable_devices,
        "scenarios": scenario_results,
        "incidents_created": len(all_demo_incidents),
        "warnings": warnings,
    }


def preview_production_cleanup(
    *,
    credentials_path: Path | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Inspect demo records and orphaned demo-device records without modifying the database."""
    target_db = db if db is not None else get_db()
    demo_counts: dict[str, int] = {}
    total_demo = 0
    for col in DEMO_COLLECTIONS:
        cnt = int(target_db[col].count_documents({"is_demo": True}))
        if cnt > 0:
            demo_counts[col] = cnt
            total_demo += cnt

    demo_device_ids = [
        d["device_id"]
        for d in target_db["devices"].find({"is_demo": True}, {"device_id": 1})
        if d.get("device_id")
    ]
    orphaned_counts: dict[str, int] = {}
    total_orphaned = 0
    if demo_device_ids:
        for col in ("activity", "device_events", "commands", "incidents", "ai_review_queue", "device_streaks"):
            cnt = int(
                target_db[col].count_documents(
                    {"device_id": {"$in": demo_device_ids}, "is_demo": {"$ne": True}}
                )
            )
            if cnt > 0:
                orphaned_counts[col] = cnt
                total_orphaned += cnt

    cred_file = credentials_path or _DEFAULT_CREDENTIALS_FILE
    return {
        "db_name": str(target_db.name),
        "demo_counts": demo_counts,
        "total_demo": total_demo,
        "orphaned_counts": orphaned_counts,
        "total_orphaned": total_orphaned,
        "credentials_file_exists": cred_file.exists(),
        "credentials_file": str(cred_file),
    }


def clean_production_database(
    *,
    confirm_db_name: str,
    remove_credentials_file: bool = True,
    credentials_path: Path | None = None,
    db: Database | None = None,
) -> dict[str, Any]:
    """Safely remove all is_demo=True records (and demo-device orphans) after explicit DB-name confirmation.

    Never deletes genuine non-demo users, curated rules, settings, or real production data.
    """
    target_db = db if db is not None else get_db()
    db_name = str(target_db.name or "").strip()
    if str(confirm_db_name or "").strip() != db_name:
        raise DemoSafetyError(
            f"Confirmation mismatch: expected database name '{db_name}' before deleting demo records."
        )

    demo_device_ids = [
        d["device_id"]
        for d in target_db["devices"].find({"is_demo": True}, {"device_id": 1})
        if d.get("device_id")
    ]

    deleted_counts: dict[str, int] = {}
    total_deleted = 0

    # First remove any non-tagged records linked exclusively to demo devices.
    if demo_device_ids:
        for col in ("activity", "device_events", "commands", "incidents", "ai_review_queue", "device_streaks"):
            res = target_db[col].delete_many(
                {"device_id": {"$in": demo_device_ids}, "is_demo": {"$ne": True}}
            )
            if res.deleted_count > 0:
                deleted_counts[col] = deleted_counts.get(col, 0) + int(res.deleted_count)
                total_deleted += int(res.deleted_count)

    # Remove all explicitly tagged is_demo=True documents across collections.
    for col in DEMO_COLLECTIONS:
        res = target_db[col].delete_many({"is_demo": True})
        if res.deleted_count > 0:
            deleted_counts[col] = deleted_counts.get(col, 0) + int(res.deleted_count)
            total_deleted += int(res.deleted_count)

    cred_file = credentials_path or _DEFAULT_CREDENTIALS_FILE
    removed_cred_file = False
    if remove_credentials_file and cred_file.exists():
        cred_file.unlink()
        removed_cred_file = True

    log_event(
        actor_id=None,
        action="production_demo_cleanup",
        target=db_name,
        ip="cli",
        outcome="success",
        details={
            "total_deleted": total_deleted,
            "collections": deleted_counts,
            "removed_credentials_file": removed_cred_file,
        },
    )
    return {
        "db_name": db_name,
        "total_deleted": total_deleted,
        "counts": deleted_counts,
        "removed_credentials_file": removed_cred_file,
    }
