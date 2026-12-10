"""Phase 9 tests: faculty/subjects, overlap rules, approval gating, exceptions, timezone & RBAC."""

from __future__ import annotations

from datetime import datetime, timezone
import pytest

from app.security.validators import ValidationError
from app.services.faculty_service import create_faculty, create_subject, update_faculty
from app.services.lab_service import create_lab
from app.services.timetable_service import (
    add_timetable_entry,
    approve_timetable,
    archive_timetable,
    create_exception,
    create_timetable,
    get_active_entry,
    update_timetable_entry,
)
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def test_overlap_rules_and_batch_handling(db_or_skip):
    """Enforce section/batch, faculty, and lab overlap rules while allowing distinct batches and adjacent slots."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    f1 = create_faculty(name="Prof A", email="profa@college.edu", department="CSE", actor_user=admin, db=db_or_skip)
    f2 = create_faculty(name="Prof B", email="profb@college.edu", department="CSE", actor_user=admin, db=db_or_skip)
    create_subject(code="CS301", name="Networks", subject_type="both", actor_user=admin, db=db_or_skip)
    lab1 = create_lab(name="Net Lab 1", building="B1", room="101", actor_user=admin)
    lab2 = create_lab(name="Net Lab 2", building="B1", room="102", actor_user=admin)

    tt_a = create_timetable(
        branch="CSE", section="A", academic_term="2026-S1",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    tt_b = create_timetable(
        branch="CSE", section="B", academic_term="2026-S1",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )

    # End before start rejected.
    with pytest.raises(ValidationError):
        add_timetable_entry(
            timetable_id=str(tt_a["_id"]), day_of_week=0, start_time="11:00", end_time="10:00",
            subject_code="CS301", faculty_id=str(f1["_id"]), session_type="practical",
            lab_code=lab1["lab_code"], batch="B1", actor_user=admin, db=db_or_skip,
        )

    # Valid B1 practical 10:00-12:00 in lab1 by Prof A.
    add_timetable_entry(
        timetable_id=str(tt_a["_id"]), day_of_week=0, start_time="10:00", end_time="12:00",
        subject_code="CS301", faculty_id=str(f1["_id"]), session_type="practical",
        lab_code=lab1["lab_code"], batch="B1", actor_user=admin, db=db_or_skip,
    )

    # Distinct batch B2 at same time with Prof B in lab2 is ALLOWED.
    add_timetable_entry(
        timetable_id=str(tt_a["_id"]), day_of_week=0, start_time="10:00", end_time="12:00",
        subject_code="CS301", faculty_id=str(f2["_id"]), session_type="practical",
        lab_code=lab2["lab_code"], batch="B2", actor_user=admin, db=db_or_skip,
    )

    # Same batch B1 overlap rejected.
    with pytest.raises(ValidationError):
        add_timetable_entry(
            timetable_id=str(tt_a["_id"]), day_of_week=0, start_time="11:00", end_time="13:00",
            subject_code="CS301", faculty_id=str(f2["_id"]), session_type="theory",
            batch="B1", actor_user=admin, db=db_or_skip,
        )

    # Faculty double-booking across section B rejected.
    with pytest.raises(ValidationError):
        add_timetable_entry(
            timetable_id=str(tt_b["_id"]), day_of_week=0, start_time="10:30", end_time="11:30",
            subject_code="CS301", faculty_id=str(f1["_id"]), session_type="theory",
            actor_user=admin, db=db_or_skip,
        )

    # Lab double-booking across section B rejected.
    with pytest.raises(ValidationError):
        add_timetable_entry(
            timetable_id=str(tt_b["_id"]), day_of_week=0, start_time="10:30", end_time="11:30",
            subject_code="CS301", faculty_id=str(f2["_id"]), session_type="practical",
            lab_code=lab1["lab_code"], actor_user=admin, db=db_or_skip,
        )

    # Back-to-back adjacent slot 12:00-13:00 is ALLOWED.
    add_timetable_entry(
        timetable_id=str(tt_a["_id"]), day_of_week=0, start_time="12:00", end_time="13:00",
        subject_code="CS301", faculty_id=str(f1["_id"]), session_type="theory",
        actor_user=admin, db=db_or_skip,
    )


def test_approval_gating_exception_priority_and_timezone_boundaries(db_or_skip):
    """Draft timetables never match; approved matches with priority holiday > cancellation > substitution > normal."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    f_main = create_faculty(name="Main Prof", email="main@college.edu", department="CSE", actor_user=admin, db=db_or_skip)
    f_sub = create_faculty(name="Sub Prof", email="sub@college.edu", department="CSE", actor_user=admin, db=db_or_skip)
    create_subject(code="CS401", name="Cyber", subject_type="practical", actor_user=admin, db=db_or_skip)
    lab = create_lab(name="Cyber Lab", building="B1", room="201", actor_user=admin)

    tt = create_timetable(
        branch="CSE", section="A", academic_term="2026-S1",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    # Friday (day_of_week=4) 01:00-02:00 IST tests UTC-to-IST midnight crossover!
    # 2026-12-10T20:00:00Z = 2026-12-11 01:30 IST (Friday).
    entry_midnight = add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=4, start_time="01:00", end_time="02:00",
        subject_code="CS401", faculty_id=str(f_main["_id"]), session_type="practical",
        lab_code=lab["lab_code"], actor_user=admin, db=db_or_skip,
    )
    # Monday (day_of_week=0, e.g. 2026-12-07) 10:00-11:00 IST = 04:30-05:30 UTC.
    entry_mon = add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=0, start_time="10:00", end_time="11:00",
        subject_code="CS401", faculty_id=str(f_main["_id"]), session_type="practical",
        lab_code=lab["lab_code"], actor_user=admin, db=db_or_skip,
    )

    mon_1000_ist = datetime(2026, 12, 7, 4, 30, 0, tzinfo=timezone.utc)  # 10:00 IST
    mon_1100_ist = datetime(2026, 12, 7, 5, 30, 0, tzinfo=timezone.utc)  # 11:00 IST (end boundary)
    fri_0130_ist = datetime(2026, 12, 10, 20, 0, 0, tzinfo=timezone.utc)  # 01:30 IST Friday

    # Draft timetable must return 'none'.
    assert get_active_entry("CSE", "A", lab["lab_code"], mon_1000_ist, db=db_or_skip)["status"] == "none"

    # Approve timetable -> scheduled matches at 10:00 IST and 01:30 IST Friday, NOT at 11:00 IST.
    approve_timetable(str(tt["_id"]), actor_user=admin, db=db_or_skip)
    res_norm = get_active_entry("CSE", "A", lab["lab_code"], mon_1000_ist, db=db_or_skip)
    assert res_norm["status"] == "scheduled"
    assert res_norm["faculty_id"] == f_main["_id"]
    assert get_active_entry("CSE", "A", lab["lab_code"], mon_1100_ist, db=db_or_skip)["status"] == "none"
    assert get_active_entry("CSE", "A", lab["lab_code"], fri_0130_ist, db=db_or_skip)["status"] == "scheduled"

    # Substitution overrides normal.
    create_exception(
        exception_type="substitution", start_date="2026-12-07", end_date="2026-12-07",
        entry_id=entry_mon["_id"], substitute_faculty_id=str(f_sub["_id"]),
        actor_user=admin, db=db_or_skip,
    )
    res_sub = get_active_entry("CSE", "A", lab["lab_code"], mon_1000_ist, db=db_or_skip)
    assert res_sub["status"] == "substituted"
    assert res_sub["faculty_id"] == f_sub["_id"]

    # Cancellation overrides substitution.
    create_exception(
        exception_type="cancellation", start_date="2026-12-07", end_date="2026-12-07",
        entry_id=entry_mon["_id"], actor_user=admin, db=db_or_skip,
    )
    res_can = get_active_entry("CSE", "A", lab["lab_code"], mon_1000_ist, db=db_or_skip)
    assert res_can["status"] == "cancelled"
    assert res_can["faculty_id"] is None

    # Holiday overrides cancellation.
    create_exception(
        exception_type="holiday", start_date="2026-12-07", end_date="2026-12-07",
        scope="all", reason="College Holiday", actor_user=admin, db=db_or_skip,
    )
    res_hol = get_active_entry("CSE", "A", lab["lab_code"], mon_1000_ist, db=db_or_skip)
    assert res_hol["status"] == "holiday"

    # Archived timetable no longer matches even without exceptions.
    archive_timetable(str(tt["_id"]), actor_user=admin, db=db_or_skip)
    assert get_active_entry("CSE", "A", lab["lab_code"], fri_0130_ist, db=db_or_skip)["status"] == "none"


def test_timetable_permissions_per_role(client, db_or_skip):
    """Faculty cannot manage timetables (403); lab_admin and super_admin can."""
    create_user(email="fac@college.edu", name="Faculty", role="faculty", password=_PW)
    create_user(email="lab@college.edu", name="Lab Admin", role="lab_admin", password=_PW)

    _login(client, "fac@college.edu")
    assert client.get("/timetables").status_code == 403
    assert client.get("/timetables/faculty").status_code == 403
    assert client.get("/timetables/exceptions").status_code == 403
    client.post("/logout")

    _login(client, "lab@college.edu")
    assert client.get("/timetables").status_code == 200
    assert client.get("/timetables/faculty").status_code == 200


def test_edit_timetable_entry_and_faculty_update(db_or_skip):
    """Editing an entry enforces overlap rules; faculty active status updates cleanly."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    fac = create_faculty(name="Prof Edit", email="edit@college.edu", department="CSE", actor_user=admin, db=db_or_skip)
    create_subject(code="CS501", name="AI", subject_type="theory", actor_user=admin, db=db_or_skip)
    tt = create_timetable(
        branch="CSE", section="A", academic_term="2026-S1",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    e1 = add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=1, start_time="09:00", end_time="10:00",
        subject_code="CS501", faculty_id=str(fac["_id"]), session_type="theory", actor_user=admin, db=db_or_skip,
    )
    add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=1, start_time="10:00", end_time="11:00",
        subject_code="CS501", faculty_id=str(fac["_id"]), session_type="theory", actor_user=admin, db=db_or_skip,
    )

    # Expanding e1 into 10:00-11:00 must fail overlap check.
    with pytest.raises(ValidationError):
        update_timetable_entry(
            timetable_id=str(tt["_id"]), entry_id=str(e1["_id"]), day_of_week=1,
            start_time="09:00", end_time="10:30", subject_code="CS501",
            faculty_id=str(fac["_id"]), session_type="theory", actor_user=admin, db=db_or_skip,
        )

    # Valid edit to 08:30-10:00 succeeds.
    updated = update_timetable_entry(
        timetable_id=str(tt["_id"]), entry_id=str(e1["_id"]), day_of_week=1,
        start_time="08:30", end_time="10:00", subject_code="CS501",
        faculty_id=str(fac["_id"]), session_type="theory", actor_user=admin, db=db_or_skip,
    )
    assert updated["start_time"] == "08:30"

    # Deactivate faculty.
    fac_upd = update_faculty(
        str(fac["_id"]), name="Prof Edit", email="edit@college.edu",
        department="CSE", is_active=False, actor_user=admin, db=db_or_skip,
    )
    assert fac_upd["is_active"] is False
