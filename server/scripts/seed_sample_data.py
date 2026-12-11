"""Idempotent professional sample-data seeder & cleaner for Smart Campus Shield AI.

Safety guarantees:
- Marks every generated record with `is_sample: True` and `sample_batch: "phase3_sample_v1"`.
- Never overwrites or deletes genuine production users, devices, credentials, timetables, or settings.
- Sample devices use `api_key_hash: "SAMPLE_NON_AUTHENTICABLE"` and cannot authenticate.
- Sample students are stored in `student_registrations` only (not `users`) and cannot log in.
- Sample notification logs use `@sample.invalid` and `status: "sample_logged"` (no real emails sent).

Usage:
    cd server
    .\\.venv\\Scripts\\python.exe scripts/seed_sample_data.py
    .\\.venv\\Scripts\\python.exe scripts/seed_sample_data.py --reset
    .\\.venv\\Scripts\\python.exe scripts/seed_sample_data.py --clear
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import random
import sys
from pathlib import Path
from typing import Any
from bson import ObjectId

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app import create_app
from app.models.db import get_db

SAMPLE_BATCH = "phase3_sample_v1"

SAMPLE_COLLECTIONS: tuple[str, ...] = (
    "activity",
    "device_events",
    "devices",
    "email_logs",
    "faculty",
    "incidents",
    "labs",
    "student_registrations",
)

STUDENT_NAMES: list[str] = [
    "Aarav Kulkarni", "Ananya Deshmukh", "Rohan Choudhary", "Priya Patidar", "Siddharth Joshi",
    "Ishita Tiwari", "Kabir Malhotra", "Sneha Raghuwanshi", "Aditya Bhargava", "Nandini Saxena",
    "Pranav Solanki", "Meera Dubey", "Harshvardhan Parmar", "Tanvi Agrawal", "Yuvraj Rathore",
    "Divya Shrivastava", "Karanveer Chauhan", "Rashi Gupta", "Nikhil Vyas", "Aishwarya Nair",
    "Devansh Mishra", "Pooja Kushwah", "Manan Trivedi", "Shruti Bansal", "Vivaan Jain",
    "Kritika Sen", "Utkarsh Shukla", "Muskan Thakur", "Aryaman Verma", "Sanya Sharma",
]

FACULTY_SPEC: list[tuple[str, str, str]] = [
    ("Dr. Rajesh Kulkarni", "rajesh.kulkarni@sample.invalid", "CSE"),
    ("Prof. Ananya Deshmukh", "ananya.deshmukh@sample.invalid", "CSE"),
    ("Mr. Vivek Tiwari", "vivek.tiwari@sample.invalid", "IT"),
    ("Ms. Neha Sharma", "neha.sharma@sample.invalid", "IT"),
    ("Dr. Sandeep Verma", "sandeep.verma@sample.invalid", "ECE"),
    ("Prof. Pooja Nair", "pooja.nair@sample.invalid", "CSE"),
    ("Mr. Rohit Joshi", "rohit.joshi@sample.invalid", "ECE"),
]

INCIDENT_TEMPLATES: list[dict[str, Any]] = [
    {
        "category": "gaming",
        "severity": "high",
        "risk_score": 84,
        "status": "open",
        "reason": "Restricted gaming portal accessed continuously for >120s during lab hours (poki.com).",
        "action": "Issue warning and close restricted browser tab.",
        "ai_label": "gaming",
        "ai_explanation": "Domain poki.com and window title match online browser gaming policy rule.",
        "days_ago": 0,
    },
    {
        "category": "unauthorized_app",
        "severity": "high",
        "risk_score": 88,
        "status": "open",
        "reason": "Unauthorized peer-to-peer / torrent client executed (utorrent.exe).",
        "action": "Terminate unauthorized process and notify lab administrator.",
        "ai_label": "unauthorized_app",
        "ai_explanation": "Executable utorrent.exe is prohibited on campus lab workstations.",
        "days_ago": 0,
    },
    {
        "category": "proxy_vpn",
        "severity": "critical",
        "risk_score": 92,
        "status": "escalated",
        "reason": "Repeated attempts (4x in 15 min) to bypass firewall via web proxy (proxysite.com).",
        "action": "Lock workstation temporarily and escalate to College Admin.",
        "ai_label": "proxy_vpn",
        "ai_explanation": "Repeated proxy bypass pattern indicates intentional network policy evasion.",
        "days_ago": 1,
    },
    {
        "category": "tamper_suspected",
        "severity": "critical",
        "risk_score": 95,
        "status": "admin_intervention_requested",
        "reason": "Agent heartbeat interrupted and Chrome extension bridge disconnected unexpectedly.",
        "action": "Inspect physical workstation and verify agent service integrity.",
        "ai_label": "tamper",
        "ai_explanation": "Sudden telemetry drop while Windows session remained active.",
        "days_ago": 1,
    },
    {
        "category": "gaming",
        "severity": "medium",
        "risk_score": 72,
        "status": "acknowledged",
        "reason": "Restricted betting/gaming domain detected (bet365.com).",
        "action": "Acknowledge incident and block domain on workstation.",
        "ai_label": "gaming",
        "ai_explanation": "Domain bet365.com matched restricted gambling/gaming category.",
        "days_ago": 2,
    },
    {
        "category": "unauthorized_app",
        "severity": "high",
        "risk_score": 86,
        "status": "acknowledged",
        "reason": "Memory inspection / game-hacking tool launched (cheatengine.exe).",
        "action": "Kill process and review student lab session.",
        "ai_label": "security_risk",
        "ai_explanation": "cheatengine.exe poses security and system integrity risk.",
        "days_ago": 2,
    },
    {
        "category": "agent_offline",
        "severity": "medium",
        "risk_score": 60,
        "status": "open",
        "reason": "Lab workstation agent failed to report heartbeat for >45 minutes during scheduled slot.",
        "action": "Check workstation network connectivity and agent status.",
        "ai_label": "availability",
        "ai_explanation": "Missing heartbeat during scheduled lab period.",
        "days_ago": 3,
    },
    {
        "category": "suspicious_activity",
        "severity": "medium",
        "risk_score": 68,
        "status": "resolved",
        "reason": "Unusual off-hours PowerShell & unrecognized binary execution pattern.",
        "action": "Verified with faculty as authorized compiler test; marked resolved.",
        "ai_label": "anomaly",
        "ai_explanation": "IsolationForest flagged atypical process launch cadence.",
        "days_ago": 4,
    },
    {
        "category": "gaming",
        "severity": "medium",
        "risk_score": 74,
        "status": "resolved",
        "reason": "Restricted browser game portal accessed (crazygames.com).",
        "action": "Warning delivered; student closed tab.",
        "ai_label": "gaming",
        "ai_explanation": "Matched restricted gaming domain list.",
        "days_ago": 4,
    },
    {
        "category": "unauthorized_app",
        "severity": "medium",
        "risk_score": 70,
        "status": "resolved",
        "reason": "Unauthorized remote-desktop tool launched (anydesk.exe).",
        "action": "Terminated remote session and reminded student of lab policy.",
        "ai_label": "remote_access",
        "ai_explanation": "Third-party remote access software is restricted in labs.",
        "days_ago": 5,
    },
    {
        "category": "proxy_vpn",
        "severity": "high",
        "risk_score": 82,
        "status": "resolved",
        "reason": "VPN client binary detected (protonvpn.exe).",
        "action": "Killed VPN process and logged policy warning.",
        "ai_label": "proxy_vpn",
        "ai_explanation": "Unauthorized VPN client violates campus network routing policy.",
        "days_ago": 6,
    },
    {
        "category": "tamper_suspected",
        "severity": "high",
        "risk_score": 89,
        "status": "resolved",
        "reason": "Attempted manual termination of monitoring tray process.",
        "action": "Watchdog auto-restarted agent; lab admin notified.",
        "ai_label": "tamper",
        "ai_explanation": "Process stop signal detected outside maintenance window.",
        "days_ago": 6,
    },
]


def clear_sample_data() -> dict[str, int]:
    """Delete ONLY documents tagged with is_sample=True."""
    db = get_db()
    counts: dict[str, int] = {}
    for col in SAMPLE_COLLECTIONS:
        res = db[col].delete_many({"is_sample": True})
        if res.deleted_count > 0:
            counts[col] = int(res.deleted_count)
    return counts


def seed_sample_data(*, reset: bool = False) -> dict[str, Any]:
    """Populate realistic, deterministic sample records without touching real production data."""
    db = get_db()
    if reset:
        clear_sample_data()

    existing_students = db["student_registrations"].count_documents({"is_sample": True})
    if existing_students >= 30:
        return {"skipped": True, "reason": "Sample data already present (30 sample students exist)."}

    rng = random.Random(2026)
    now = datetime.now(timezone.utc)
    branches = ["CSE", "IT", "ECE"]
    sections_by_branch = {"CSE": ["CS-3", "A", "B"], "IT": ["A", "B"], "ECE": ["A"]}

    # 1. Ensure labs (reuse existing labs if present, only add missing ECE-LAB-1 as sample)
    lab_codes = [
        d["lab_code"]
        for d in db["labs"].find({"is_deleted": {"$ne": True}}, {"lab_code": 1})
        if d.get("lab_code") in {"LAB-1", "LAB-2", "LAB-4", "LAB-5", "CC-5"}
    ]
    if "ECE-LAB-1" not in lab_codes and db["labs"].find_one({"lab_code": "ECE-LAB-1"}) is None:
        db["labs"].insert_one(
            {
                "lab_code": "ECE-LAB-1",
                "name": "ECE-Lab-1",
                "building": "ECE Block",
                "room": "204",
                "notes": "Sample ECE Embedded Systems Lab",
                "is_deleted": False,
                "is_sample": True,
                "sample_batch": SAMPLE_BATCH,
                "created_at": now - timedelta(days=30),
                "updated_at": now - timedelta(days=30),
            }
        )
        lab_codes.append("ECE-LAB-1")
    if not lab_codes:
        lab_codes = ["LAB-1", "LAB-2", "LAB-4", "LAB-5", "CC-5"]

    # 2. Sample Faculty (7)
    faculty_docs: list[dict[str, Any]] = []
    for name, email, dept in FACULTY_SPEC:
        existing_fac = db["faculty"].find_one({"email": email})
        if existing_fac is None:
            doc = {
                "name": name,
                "email": email,
                "department": dept,
                "user_id": None,
                "is_active": True,
                "is_sample": True,
                "sample_batch": SAMPLE_BATCH,
                "created_at": now - timedelta(days=20),
                "updated_at": now - timedelta(days=20),
            }
            res = db["faculty"].insert_one(doc)
            doc["_id"] = res.inserted_id
            faculty_docs.append(doc)
        else:
            faculty_docs.append(existing_fac)

    # 3. Sample Students (30)
    student_docs: list[dict[str, Any]] = []
    os_choices = ["windows", "windows", "windows", "linux", "macos"]
    for idx, full_name in enumerate(STUDENT_NAMES, start=1):
        uid = f"SCU-SMP-{idx:04d}"
        enroll = f"0801{branches[idx % len(branches)][:2]}23{1000 + idx}"
        branch = branches[idx % len(branches)]
        section = sections_by_branch[branch][idx % len(sections_by_branch[branch])]
        os_plat = os_choices[idx % len(os_choices)]
        if db["student_registrations"].find_one({"user_id": uid}) is not None:
            continue
        doc = {
            "user_id": uid,
            "full_name": full_name,
            "enrollment_number": enroll,
            "email": f"{full_name.lower().replace(' ', '.')}.{idx}@sample.invalid",
            "branch": branch,
            "section": section,
            "os_platform": os_plat,
            "os_display": os_plat.capitalize(),
            "registration_status": "registered",
            "verification_status": "verified" if idx <= 24 else "pending_admin_approval",
            "enrollment_status": "enrolled" if idx <= 25 else "pending_device",
            "device_ids": [f"SCS-SMP-{idx:02d}"] if idx <= 25 else [],
            "is_active": True,
            "email_verified": idx <= 24,
            "consent_accepted": True,
            "consent_accepted_at": now - timedelta(days=rng.randint(1, 14)),
            "is_sample": True,
            "sample_batch": SAMPLE_BATCH,
            "created_at": now - timedelta(days=rng.randint(1, 14)),
            "updated_at": now - timedelta(days=rng.randint(0, 2)),
        }
        db["student_registrations"].insert_one(doc)
        student_docs.append(doc)

    # 4. Sample Lab Computers (25)
    device_docs: list[dict[str, Any]] = []
    for idx in range(1, 26):
        dev_id = f"SCS-SMP-{idx:02d}"
        if db["devices"].find_one({"device_id": dev_id}) is not None:
            continue
        branch = branches[idx % len(branches)]
        section = sections_by_branch[branch][idx % len(sections_by_branch[branch])]
        lab = lab_codes[idx % len(lab_codes)]
        is_offline = idx in {7, 14, 21, 25}
        last_seen = now - timedelta(days=rng.randint(1, 3)) if is_offline else now - timedelta(minutes=rng.randint(5, 90))
        doc = {
            "device_id": dev_id,
            "api_key_hash": "SAMPLE_NON_AUTHENTICABLE",
            "hostname": f"{lab}-PC-{idx:02d}",
            "hostname_reported": f"{lab}-PC-{idx:02d}",
            "lab_code": lab,
            "branch": branch,
            "section": section,
            "student_user_id": f"SCU-SMP-{idx:04d}",
            "os_platform": "windows" if idx % 4 != 0 else "linux",
            "notes": "Sample lab workstation (non-authenticable)",
            "status": "offline" if is_offline else "active",
            "is_deleted": False,
            "tamper_suspected": idx in {4, 12},
            "tamper_flags": ["bridge_disconnected"] if idx in {4, 12} else [],
            "last_event": "agent_started",
            "queue_lag_seconds": rng.randint(0, 4),
            "ip_address": f"10.20.{idx % 4 + 1}.{10 + idx}",
            "agent_version": "0.2.0-sample",
            "last_seen_at": last_seen,
            "health": {
                "cpu_percent": round(rng.uniform(12.0, 68.0), 1),
                "memory_percent": round(rng.uniform(28.0, 79.0), 1),
                "disk_percent": round(rng.uniform(22.0, 71.0), 1),
            },
            "is_sample": True,
            "sample_batch": SAMPLE_BATCH,
            "created_at": now - timedelta(days=rng.randint(7, 25)),
            "updated_at": last_seen,
        }
        db["devices"].insert_one(doc)
        device_docs.append(doc)

    # 5. Activity Records (120 realistic website & application telemetry samples)
    normal_apps = [
        ("code.exe", "main.py - Visual Studio Code", None),
        ("python.exe", "Python 3.12 Lab Exercise", None),
        ("chrome.exe", "Python 3.12 Documentation", "docs.python.org"),
        ("chrome.exe", "GitHub - Campus Lab Repo", "github.com"),
        ("chrome.exe", "Stack Overflow - Flask MongoDB", "stackoverflow.com"),
    ]
    restricted_apps = [
        ("chrome.exe", "Poki - Free Online Games", "poki.com"),
        ("utorrent.exe", "uTorrent 3.6", None),
        ("chrome.exe", "ProxySite - Free Web Proxy", "proxysite.com"),
        ("cheatengine.exe", "Cheat Engine 7.5", None),
        ("chrome.exe", "Bet365 Sports", "bet365.com"),
    ]
    act_docs: list[dict[str, Any]] = []
    for i in range(120):
        dev = device_docs[i % len(device_docs)]
        is_restricted = (i % 6 == 0)
        app_name, title, domain = (
            restricted_apps[i % len(restricted_apps)] if is_restricted else normal_apps[i % len(normal_apps)]
        )
        ts = now - timedelta(days=i % 7, hours=rng.randint(1, 8), minutes=rng.randint(0, 59))
        act_docs.append(
            {
                "idempotency_key": f"sample-act-{i:04d}",
                "device_id": dev["device_id"],
                "lab_code": dev["lab_code"],
                "timestamp": ts,
                "app_name": app_name,
                "window_title": title,
                "domain": domain,
                "registrable_domain": domain,
                "interval_seconds": 10,
                "ai_label": "restricted" if is_restricted else "academic",
                "risk_score": rng.randint(70, 92) if is_restricted else rng.randint(5, 20),
                "is_sample": True,
                "sample_batch": SAMPLE_BATCH,
            }
        )
    if act_docs:
        db["activity"].insert_many(act_docs)

    # 6. Security Incidents (12 varied realistic incidents)
    inc_docs: list[dict[str, Any]] = []
    for idx, tpl in enumerate(INCIDENT_TEMPLATES, start=1):
        dev = device_docs[(idx * 2 - 1) % len(device_docs)]
        fac = faculty_docs[idx % len(faculty_docs)]
        created_at = now - timedelta(days=tpl["days_ago"], hours=rng.randint(1, 6))
        inc_id = ObjectId()
        inc_doc = {
            "_id": inc_id,
            "incident_id": f"INC-SMP-{idx:03d}",
            "device_id": dev["device_id"],
            "student_user_id": dev.get("student_user_id"),
            "lab_code": dev["lab_code"],
            "branch": dev["branch"],
            "section": dev["section"],
            "category": tpl["category"],
            "severity": tpl["severity"],
            "risk_score": tpl["risk_score"],
            "status": tpl["status"],
            "sample_count": rng.randint(12, 24),
            "detection_reason": tpl["reason"],
            "recommended_action": tpl["action"],
            "ai_label": tpl["ai_label"],
            "ai_explanation": tpl["ai_explanation"],
            "assigned_faculty_id": fac["_id"],
            "assigned_to_name": fac["name"],
            "assigned_to_email": fac["email"],
            "assignment_source": "faculty",
            "processed_event_ids": [f"sample-evt-{idx:03d}"],
            "started_at": created_at,
            "created_at": created_at,
            "updated_at": created_at,
            "is_sample": True,
            "sample_batch": SAMPLE_BATCH,
        }
        inc_docs.append(inc_doc)
    if inc_docs:
        db["incidents"].insert_many(inc_docs)

    # 7. Sample Notification History (10)
    email_docs: list[dict[str, Any]] = []
    for idx, inc in enumerate(inc_docs[:10], start=1):
        email_docs.append(
            {
                "incident_id": inc["_id"],
                "category": "incident_alert",
                "recipient": inc["assigned_to_email"],
                "subject": f"[Sample Alert] {inc['category'].upper()} - {inc['lab_code']} ({inc['device_id']})",
                "status": "sample_logged",
                "attempts": 1,
                "error_summary": None,
                "is_sample": True,
                "sample_batch": SAMPLE_BATCH,
                "sent_at": inc["created_at"],
                "created_at": inc["created_at"],
                "updated_at": inc["created_at"],
            }
        )
    if email_docs:
        db["email_logs"].insert_many(email_docs)

    return {
        "skipped": False,
        "students": len(student_docs),
        "devices": len(device_docs),
        "faculty": len(faculty_docs),
        "activity": len(act_docs),
        "incidents": len(inc_docs),
        "email_logs": len(email_docs),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed or clear realistic sample data.")
    parser.add_argument("--reset", action="store_true", help="Clear existing is_sample records and re-seed.")
    parser.add_argument("--clear", action="store_true", help="Remove only is_sample=True records.")
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        if args.clear:
            cleared = clear_sample_data()
            print(f"Cleared sample records: {cleared}")
            return 0
        res = seed_sample_data(reset=args.reset)
        print(f"Sample seed result: {res}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
