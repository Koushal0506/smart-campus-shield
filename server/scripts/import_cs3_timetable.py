"""Idempotent importer for Indore Institute of Science & Technology CS-3 (Sept-Dec 2026) Timetable.

Creates/ensures:
- Section 'CS-3' in settings.allowed_sections
- Labs/Rooms: LAB-1, LAB-2, LAB-4, LAB-5, SH-1, CC-5, ROOM-32
- All 10 Faculty members from the timetable
- All 10 Subjects (CS-501..CS-508, PDP, APT, SIG)
- Approved Timetable for CSE / CS-3 (effective 2026-09-07 to 2026-12-31) with all weekly entries

Usage:
    cd server
    .\\.venv\\Scripts\\python.exe scripts/import_cs3_timetable.py
"""

from __future__ import annotations

import sys
from pathlib import Path

_SERVER_DIR = Path(__file__).resolve().parent.parent
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from app import create_app
from app.models.db import get_db
from app.models.lab import find_lab_by_code, find_lab_by_name
from app.services.device_service import get_allowed_branches_and_sections
from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.timetable_service import (
    add_timetable_entry,
    approve_timetable,
    create_timetable,
)

LABS_SPEC = [
    ("Lab-1", "CSE Block", "Lab-1", "DBMS / Programming Lab 1"),
    ("Lab-2", "CSE Block", "Lab-2", "TOC / Programming Lab 2"),
    ("Lab-4", "CSE Block", "Lab-4", "Python Lab 4"),
    ("Lab-5", "CSE Block", "Lab-5", "Linux Lab 5"),
    ("SH-1", "Main Block", "SH-1", "Seminar Hall 1 (APTTI)"),
    ("CC-5", "Computer Center", "CC-5", "Competitive Coding Lab CC-5"),
    ("Class Room No. 32", "CSE Block", "32", "CS-3 III Year Classroom"),
]

FACULTY_SPEC = [
    ("RJ", "Dr. Rakesh Jain", "rakesh.jain@iist.campus.local", "CSE"),
    ("PJ", "Ms. Praveena Joshi", "praveena.joshi@iist.campus.local", "CSE"),
    ("MS", "Mr. Manish Sharma", "manish.sharma@iist.campus.local", "CSE"),
    ("MJD", "Mr. Mayur Jagdale", "mayur.jagdale@iist.campus.local", "CSE"),
    ("DPS", "Dr. Poorva Shukla", "poorva.shukla@iist.campus.local", "CSE"),
    ("SJ", "Ms. Smriti Jain", "smriti.jain@iist.campus.local", "CSE"),
    ("SD", "Ms. Shreya Dubey", "shreya.dubey@iist.campus.local", "CSE"),
    ("AS", "Mr. Arun Saxena", "arun.saxena@iist.campus.local", "CSE"),
    ("AB", "Mr. Abhishek Bhatnagar", "abhishek.bhatnagar@iist.campus.local", "CSE"),
    ("SSB", "Mr. Shailendra Singh Bhalla", "shailendra.bhalla@iist.campus.local", "CSE"),
]

SUBJECTS_SPEC = [
    ("CS-501", "TOC", "both"),
    ("CS-502", "DBMS", "both"),
    ("CS-503", "Cyber Security", "both"),
    ("CS-504", "IWT", "both"),
    ("CS-505", "Linux", "practical"),
    ("CS-506", "Python", "practical"),
    ("CS-508", "Minor Project", "practical"),
    ("PDP", "PDP", "theory"),
    ("APT", "APTTI", "theory"),
    ("SIG", "Comp Coding", "practical"),
]

# (day_of_week, start_time, end_time, subject_code, faculty_initials, session_type, lab_name, batch)
ENTRIES_SPEC = [
    # Monday (0)
    (0, "10:00", "11:40", "CS-506", "SJ", "practical", "Lab-4", "B1"),
    (0, "10:00", "11:40", "CS-505", "DPS", "practical", "Lab-5", "B2"),
    (0, "11:40", "12:30", "PDP", "AS", "theory", "Class Room No. 32", ""),
    (0, "12:30", "13:20", "CS-502", "PJ", "theory", "Class Room No. 32", ""),
    (0, "14:10", "15:50", "CS-508", "SD", "practical", "Class Room No. 32", ""),
    (0, "15:50", "16:40", "CS-501", "RJ", "theory", "Class Room No. 32", ""),
    # Tuesday (1)
    (1, "10:00", "10:50", "APT", "AB", "theory", "SH-1", ""),
    (1, "10:50", "11:40", "APT", "AB", "theory", "SH-1", ""),
    (1, "11:40", "12:30", "CS-502", "PJ", "theory", "Class Room No. 32", ""),
    (1, "12:30", "13:20", "PDP", "AS", "theory", "Class Room No. 32", ""),
    (1, "14:10", "15:00", "CS-504", "MJD", "theory", "Class Room No. 32", ""),
    (1, "15:00", "15:50", "CS-501", "RJ", "theory", "Class Room No. 32", ""),
    (1, "15:50", "16:40", "CS-503", "MS", "theory", "Class Room No. 32", ""),
    # Wednesday (2)
    (2, "10:00", "10:50", "CS-502", "PJ", "theory", "Class Room No. 32", ""),
    (2, "10:50", "11:40", "PDP", "AS", "theory", "Class Room No. 32", ""),
    (2, "11:40", "13:20", "CS-502", "PJ", "practical", "Lab-1", "B1"),
    (2, "11:40", "13:20", "CS-501", "RJ", "practical", "Lab-2", "B2"),
    (2, "14:10", "15:00", "CS-501", "RJ", "theory", "Class Room No. 32", ""),
    (2, "15:00", "15:50", "CS-503", "MS", "theory", "Class Room No. 32", ""),
    (2, "15:50", "16:40", "CS-504", "MJD", "theory", "Class Room No. 32", ""),
    # Thursday (3)
    (3, "10:00", "11:40", "SIG", "SSB", "practical", "CC-5", ""),
    (3, "11:40", "13:20", "CS-502", "PJ", "practical", "Lab-1", "B2"),
    (3, "11:40", "13:20", "CS-501", "RJ", "practical", "Lab-2", "B1"),
    (3, "14:10", "15:00", "CS-503", "MS", "theory", "Class Room No. 32", ""),
    (3, "15:00", "15:50", "CS-504", "MJD", "theory", "Class Room No. 32", ""),
    # Friday (4)
    (4, "10:00", "10:50", "CS-502", "PJ", "theory", "Class Room No. 32", ""),
    (4, "10:50", "11:40", "CS-501", "RJ", "theory", "Class Room No. 32", ""),
    (4, "11:40", "13:20", "SIG", "SSB", "practical", "CC-5", ""),
    (4, "14:10", "15:00", "CS-504", "MJD", "theory", "Class Room No. 32", ""),
    (4, "15:00", "16:40", "CS-506", "SJ", "practical", "Lab-4", "B2"),
    (4, "15:00", "16:40", "CS-505", "DPS", "practical", "Lab-5", "B1"),
]


def main() -> int:
    app = create_app()
    with app.app_context():
        db = get_db()
        actor = db["users"].find_one({"role": "super_admin"}) or {"_id": None, "role": "super_admin"}

        # 1. Ensure CSE & CS-3 in settings
        branches, sections = get_allowed_branches_and_sections()
        if "CSE" not in branches:
            branches.append("CSE")
            db["settings"].update_one({"key": "allowed_branches"}, {"$set": {"value": branches}}, upsert=True)
        if "CS-3" not in sections:
            sections.append("CS-3")
            db["settings"].update_one({"key": "allowed_sections"}, {"$set": {"value": sections}}, upsert=True)

        # 2. Ensure Labs
        lab_code_by_name: dict[str, str] = {}
        for name, bldg, room, notes in LABS_SPEC:
            existing = find_lab_by_name(name)
            if existing is None:
                existing = create_lab(
                    name=name,
                    building=bldg,
                    room=room,
                    notes=notes,
                    actor_user=actor,
                    ip_address="cli",
                )
            lab_code_by_name[name] = existing["lab_code"]

        # 3. Ensure Faculty
        fac_id_by_code: dict[str, str] = {}
        for code, name, email, dept in FACULTY_SPEC:
            existing = db["faculty"].find_one({"email": email})
            if existing is None:
                existing = create_faculty(
                    name=name,
                    email=email,
                    department=dept,
                    actor_user=actor,
                    ip_address="cli",
                    db=db,
                )
            fac_id_by_code[code] = str(existing["_id"])

        # 4. Ensure Subjects
        for code, name, stype in SUBJECTS_SPEC:
            if db["subjects"].find_one({"code": code}) is None:
                create_subject(
                    code=code,
                    name=name,
                    subject_type=stype,
                    actor_user=actor,
                    ip_address="cli",
                    db=db,
                )

        # 5. Ensure CS-3 Timetable
        tt = db["timetables"].find_one(
            {"branch": "CSE", "section": "CS-3", "academic_term": "2026-SEPT-DEC"}
        )
        if tt is None:
            tt = create_timetable(
                branch="CSE",
                section="CS-3",
                academic_term="2026-SEPT-DEC",
                effective_from="2026-09-07",
                effective_to="2026-12-31",
                actor_user=actor,
                ip_address="cli",
                db=db,
            )

        existing_count = db["timetable_entries"].count_documents({"timetable_id": tt["_id"]})
        added = 0
        if existing_count == 0:
            for dow, s_t, e_t, subj, fac_code, stype, lab_name, batch in ENTRIES_SPEC:
                add_timetable_entry(
                    timetable_id=str(tt["_id"]),
                    day_of_week=dow,
                    start_time=s_t,
                    end_time=e_t,
                    subject_code=subj,
                    faculty_id=fac_id_by_code[fac_code],
                    session_type=stype,
                    lab_code=lab_code_by_name[lab_name],
                    batch=batch,
                    actor_user=actor,
                    ip_address="cli",
                    db=db,
                )
                added += 1

        if tt.get("status") != "approved":
            tt = approve_timetable(str(tt["_id"]), actor_user=actor, ip_address="cli", db=db)

        print(
            f"CS-3 Timetable ready: id={tt['_id']}, status={tt['status']}, "
            f"labs={len(lab_code_by_name)}, faculty={len(fac_id_by_code)}, "
            f"subjects={len(SUBJECTS_SPEC)}, entries_added={added} (total={db['timetable_entries'].count_documents({'timetable_id': tt['_id']})})"
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
