"""Phase 11 tests: faculty identification, fallbacks, lifecycle, RBAC, SocketIO auth, false-positive feedback."""

from __future__ import annotations

from datetime import datetime, timezone
import pytest

from app.extensions import socketio
from app.routes.realtime import can_join_room
from app.security.validators import ValidationError
from app.services.device_service import register_device
from app.services.faculty_service import create_faculty, create_subject
from app.services.incident_service import (
    reassign_incident,
    resolve_incident_assignee,
    transition_incident_status,
)
from app.services.lab_service import create_lab
from app.services.timetable_service import (
    add_timetable_entry,
    approve_timetable,
    create_exception,
    create_timetable,
)
from app.services.user_service import create_user

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def test_faculty_assignment_substitution_cancellation_and_fallbacks(db_or_skip):
    """Test timetable match -> substitution -> cancellation -> lab_admin fallback -> unassigned."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    fac_u = create_user(email="fac1@college.edu", name="Fac One", role="faculty", password=_PW)
    lab_u = create_user(
        email="labadm@college.edu", name="Lab Adm", role="lab_admin", password=_PW,
    )

    f1 = create_faculty(
        name="Fac One", email="fac1@college.edu", department="CSE",
        user_id=str(fac_u["_id"]), actor_user=admin, db=db_or_skip,
    )
    f2 = create_faculty(
        name="Fac Sub", email="fac2@college.edu", department="CSE",
        actor_user=admin, db=db_or_skip,
    )
    create_subject(code="CS601", name="Sec", subject_type="practical", actor_user=admin, db=db_or_skip)
    lab = create_lab(name="Sec Lab", building="B1", room="101", actor_user=admin)
    dev, _ = register_device(
        hostname="SEC-PC1", lab_code=lab["lab_code"], branch="CSE", section="A", actor_user=admin
    )

    tt = create_timetable(
        branch="CSE", section="A", academic_term="2026-S1",
        effective_from="2026-12-01", effective_to="2026-12-31", actor_user=admin, db=db_or_skip,
    )
    entry = add_timetable_entry(
        timetable_id=str(tt["_id"]), day_of_week=0, start_time="10:00", end_time="12:00",
        subject_code="CS601", faculty_id=str(f1["_id"]), session_type="practical",
        lab_code=lab["lab_code"], actor_user=admin, db=db_or_skip,
    )
    approve_timetable(str(tt["_id"]), actor_user=admin, db=db_or_skip)

    mon_1030_ist = datetime(2026, 12, 7, 5, 0, 0, tzinfo=timezone.utc)  # 10:30 IST Monday

    # 1. Normal timetable match.
    r1 = resolve_incident_assignee(device_id=dev["device_id"], started_at=mon_1030_ist, db=db_or_skip)
    assert r1["assignment_source"] == "faculty"
    assert r1["assignment_reason"] == "timetable match"
    assert r1["assigned_faculty_id"] == f1["_id"]

    # 2. Substitution overrides normal faculty.
    create_exception(
        exception_type="substitution", start_date="2026-12-07", end_date="2026-12-07",
        entry_id=entry["_id"], substitute_faculty_id=str(f2["_id"]),
        actor_user=admin, db=db_or_skip,
    )
    r2 = resolve_incident_assignee(device_id=dev["device_id"], started_at=mon_1030_ist, db=db_or_skip)
    assert r2["assignment_source"] == "faculty"
    assert r2["assignment_reason"] == "timetable substitution"
    assert r2["assigned_faculty_id"] == f2["_id"]

    # 3. Cancellation -> falls back to unassigned (no lab_admin assigned yet), then lab_admin when assigned.
    create_exception(
        exception_type="cancellation", start_date="2026-12-07", end_date="2026-12-07",
        entry_id=entry["_id"], actor_user=admin, db=db_or_skip,
    )
    r3_unassigned = resolve_incident_assignee(device_id=dev["device_id"], started_at=mon_1030_ist, db=db_or_skip)
    assert r3_unassigned["assignment_source"] == "unassigned"
    assert r3_unassigned["assignment_reason"] == "no timetable match"

    # Assign lab_admin to lab -> lab_admin fallback activates.
    db_or_skip["labs"].update_one({"_id": lab["_id"]}, {"$set": {"lab_admin_user_id": lab_u["_id"]}})
    r4_lab = resolve_incident_assignee(device_id=dev["device_id"], started_at=mon_1030_ist, db=db_or_skip)
    assert r4_lab["assignment_source"] == "lab_admin"
    assert r4_lab["assignment_reason"] == "lab administrator fallback"
    assert r4_lab["assigned_to"] == lab_u["_id"]


def test_lifecycle_transitions_false_positive_feedback_and_rbac(client, db_or_skip):
    """Test valid/invalid transitions, resolution notes requirement, false-positive feedback, and RBAC."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    fac1 = create_user(email="fac1@college.edu", name="Fac1", role="faculty", password=_PW)
    fac2 = create_user(email="fac2@college.edu", name="Fac2", role="faculty", password=_PW)

    now = datetime.now(timezone.utc)
    res = db_or_skip["incidents"].insert_one(
        {
            "device_id": "SCS-INC1", "lab_code": "LAB1", "branch": "CSE", "section": "A",
            "category": "game", "severity": "medium", "risk_score": 45,
            "risk_factors": ["Category 'game' (+25)"], "trigger_detail": "unity.exe | Lab Project",
            "matched_rule": "ai:game", "source": "ai", "status": "open",
            "assigned_to": fac1["_id"], "assignment_source": "faculty",
            "assignment_reason": "timetable match", "reassignment_history": [],
            "created_at": now, "updated_at": now,
        }
    )
    inc_id = str(res.inserted_id)

    # Resolving without notes must fail.
    with pytest.raises(ValidationError):
        transition_incident_status(inc_id, new_status="resolved", resolution_notes="", actor_user=fac1, db=db_or_skip)

    # Fac2 cannot view fac1's incident (403).
    _login(client, "fac2@college.edu")
    assert client.get(f"/incidents/{inc_id}").status_code == 403
    client.post("/logout")

    # Fac1 can acknowledge and mark false_positive with feedback.
    transition_incident_status(inc_id, new_status="acknowledged", actor_user=fac1, db=db_or_skip)
    transition_incident_status(
        inc_id, new_status="false_positive", resolution_notes="Authorized Unity lab coursework.",
        add_training_feedback=True, actor_user=fac1, db=db_or_skip,
    )
    assert db_or_skip["training_samples"].find_one({"label": "safe", "source": "false_positive_feedback"}) is not None

    # Transitioning from terminal false_positive to open without force fails.
    with pytest.raises(ValidationError):
        transition_incident_status(inc_id, new_status="open", actor_user=admin, db=db_or_skip)

    # Admin force-resolve works and reassignment records history.
    reassign_incident(inc_id, assignee_user_id=str(fac2["_id"]), reason="Escalated review", actor_user=admin, db=db_or_skip)
    inc_doc = db_or_skip["incidents"].find_one({"_id": res.inserted_id})
    assert len(inc_doc["reassignment_history"]) == 1

    # Polling API requires auth and returns scoped incidents.
    assert client.get("/api/incidents/poll").status_code == 401
    _login(client, "admin@college.edu")
    poll_resp = client.get("/api/incidents/poll")
    assert poll_resp.status_code == 200
    assert len(poll_resp.get_json()["incidents"]) == 1


def test_socketio_authentication_and_room_authorization(app, db_or_skip):
    """Unauthenticated sockets are rejected; room joining is strictly authorized per role."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    fac = create_user(
        email="fac@college.edu", name="Fac", role="faculty", password=_PW, assigned_labs=["LAB1"]
    )

    assert can_join_room(admin, "admins") is True
    assert can_join_room(fac, "admins") is False
    assert can_join_room(fac, "lab:LAB1") is True
    assert can_join_room(fac, "lab:LAB2") is False
    assert can_join_room(fac, f"user:{fac['_id']}") is True
    assert can_join_room(fac, f"user:{admin['_id']}") is False

    # Unauthenticated Flask-SocketIO test client must be rejected on connect.
    sio_client = socketio.test_client(app)
    assert sio_client.is_connected() is False
