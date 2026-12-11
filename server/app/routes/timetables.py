"""Faculty, Subject, Manual Timetable, and Exception management routes."""

from __future__ import annotations

from bson import ObjectId
from flask import Blueprint, g, redirect, render_template, request, url_for

from app.models.db import get_db
from app.security.decorators import permission_required
from app.security.validators import ValidationError
from app.services.audit_service import log_event
from app.services.device_service import get_allowed_branches_and_sections
from app.services.email_service import send_timetable_approved_notifications
from app.services.faculty_service import (
    SUBJECT_TYPES,
    create_faculty,
    create_subject,
    list_faculty,
    list_subjects,
    update_faculty,
)
from app.services.lab_service import get_labs_for_user
from app.services.timetable_service import (
    DAY_NAMES,
    EXCEPTION_TYPES,
    SESSION_TYPES,
    add_timetable_entry,
    approve_timetable,
    archive_timetable,
    create_exception,
    create_timetable,
    get_timetable_by_id,
    list_entries_for_timetable,
    list_exceptions,
    list_timetables,
    update_timetable_entry,
)

timetables_bp = Blueprint("timetables", __name__)


@timetables_bp.get("/timetables")
@permission_required("timetable.manage")
def timetables_index():
    """List timetables (with optional branch/section filter) and render creation form."""
    branches, sections = get_allowed_branches_and_sections()
    b_filter = request.args.get("branch", "").strip()
    s_filter = request.args.get("section", "").strip()
    all_tts = list_timetables()
    filtered = [
        t for t in all_tts
        if (not b_filter or t.get("branch") == b_filter)
        and (not s_filter or t.get("section") == s_filter)
    ]
    return render_template(
        "timetables/index.html",
        timetables=filtered,
        branches=branches,
        sections=sections,
        filters={"branch": b_filter, "section": s_filter},
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@timetables_bp.post("/timetables")
@permission_required("timetable.manage")
def timetables_create():
    """Create a new draft timetable."""
    try:
        tt = create_timetable(
            branch=request.form.get("branch"),
            section=request.form.get("section"),
            academic_term=request.form.get("academic_term"),
            effective_from=request.form.get("effective_from"),
            effective_to=request.form.get("effective_to"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("timetables.timetables_index", error=str(exc)))
    return redirect(url_for("timetables.timetable_grid", timetable_id=str(tt["_id"]), message="Draft timetable created."))


@timetables_bp.get("/timetables/<timetable_id>")
@permission_required("timetable.manage")
def timetable_grid(timetable_id: str):
    """Display weekly timetable grid and add-entry modal/form."""
    tt = get_timetable_by_id(timetable_id)
    if tt is None:
        return render_template("error.html", status_code=404, message="Timetable not found."), 404

    entries = list_entries_for_timetable(tt["_id"])
    fac_map = {str(f["_id"]): f["name"] for f in list_faculty()}
    for e in entries:
        e["faculty_name"] = fac_map.get(str(e["faculty_id"]), "Unknown")

    return render_template(
        "timetables/grid.html",
        tt=tt,
        entries=entries,
        day_names=DAY_NAMES,
        subjects=list_subjects(),
        faculty_list=list_faculty(active_only=True),
        labs=get_labs_for_user(g.current_user),
        session_types=SESSION_TYPES,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@timetables_bp.post("/timetables/<timetable_id>/entries")
@permission_required("timetable.manage")
def timetable_add_entry(timetable_id: str):
    """Add an entry to a timetable with overlap enforcement."""
    try:
        add_timetable_entry(
            timetable_id=timetable_id,
            day_of_week=request.form.get("day_of_week"),
            start_time=request.form.get("start_time"),
            end_time=request.form.get("end_time"),
            subject_code=request.form.get("subject_code"),
            faculty_id=request.form.get("faculty_id"),
            session_type=request.form.get("session_type"),
            lab_code=request.form.get("lab_code", ""),
            batch=request.form.get("batch", ""),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, error=str(exc)))
    return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, message="Entry added."))


@timetables_bp.post("/timetables/<timetable_id>/entries/<entry_id>/edit")
@permission_required("timetable.manage")
def timetable_edit_entry(timetable_id: str, entry_id: str):
    """Edit an existing timetable entry with overlap enforcement."""
    try:
        update_timetable_entry(
            timetable_id=timetable_id,
            entry_id=entry_id,
            day_of_week=request.form.get("day_of_week"),
            start_time=request.form.get("start_time"),
            end_time=request.form.get("end_time"),
            subject_code=request.form.get("subject_code"),
            faculty_id=request.form.get("faculty_id"),
            session_type=request.form.get("session_type"),
            lab_code=request.form.get("lab_code", ""),
            batch=request.form.get("batch", ""),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, error=str(exc)))
    return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, message="Entry updated."))


@timetables_bp.post("/timetables/<timetable_id>/entries/<entry_id>/delete")
@permission_required("timetable.manage")
def timetable_delete_entry(timetable_id: str, entry_id: str):
    """Delete an entry from a timetable."""
    if ObjectId.is_valid(entry_id):
        get_db()["timetable_entries"].delete_one({"_id": ObjectId(entry_id)})
        log_event(
            actor_id=g.current_user.get("_id"),
            action="timetable_entry_deleted",
            target=entry_id,
            ip=request.remote_addr,
            outcome="success",
        )
    return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, message="Entry removed."))


@timetables_bp.post("/timetables/<timetable_id>/approve")
@permission_required("timetable.manage")
def timetable_approve(timetable_id: str):
    """Approve a timetable so it is active for faculty attribution."""
    try:
        tt = approve_timetable(timetable_id, actor_user=g.current_user, ip_address=request.remote_addr)
        notified = send_timetable_approved_notifications(tt)
    except ValidationError as exc:
        return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, error=str(exc)))
    return redirect(
        url_for(
            "timetables.timetable_grid",
            timetable_id=timetable_id,
            message=f"Timetable approved. Queued notifications for {notified} faculty member(s).",
        )
    )


@timetables_bp.post("/timetables/<timetable_id>/archive")
@permission_required("timetable.manage")
def timetable_archive(timetable_id: str):
    """Archive a timetable."""
    try:
        archive_timetable(timetable_id, actor_user=g.current_user, ip_address=request.remote_addr)
    except ValidationError as exc:
        return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, error=str(exc)))
    return redirect(url_for("timetables.timetable_grid", timetable_id=timetable_id, message="Timetable archived."))


@timetables_bp.get("/timetables/faculty")
@permission_required("timetable.manage")
def faculty_and_subjects():
    """Manage faculty master records and subjects."""
    faculty_users = list(get_db()["users"].find({"role": "faculty"}, {"email": 1, "name": 1}))
    return render_template(
        "timetables/faculty.html",
        faculty_list=list_faculty(),
        subjects=list_subjects(),
        subject_types=SUBJECT_TYPES,
        faculty_users=faculty_users,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@timetables_bp.post("/timetables/faculty")
@permission_required("timetable.manage")
def faculty_create():
    """Create a faculty master record."""
    try:
        create_faculty(
            name=request.form.get("name"),
            email=request.form.get("email"),
            department=request.form.get("department"),
            user_id=request.form.get("user_id"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("timetables.faculty_and_subjects", error=str(exc)))
    return redirect(url_for("timetables.faculty_and_subjects", message="Faculty record created."))


@timetables_bp.post("/timetables/faculty/<faculty_id>/update")
@permission_required("timetable.manage")
def faculty_update(faculty_id: str):
    """Update a faculty master record."""
    try:
        update_faculty(
            faculty_id,
            name=request.form.get("name"),
            email=request.form.get("email"),
            department=request.form.get("department"),
            is_active=request.form.get("is_active") == "on",
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("timetables.faculty_and_subjects", error=str(exc)))
    return redirect(url_for("timetables.faculty_and_subjects", message="Faculty record updated."))


@timetables_bp.post("/timetables/subjects")
@permission_required("timetable.manage")
def subject_create():
    """Create a subject master record."""
    try:
        create_subject(
            code=request.form.get("code"),
            name=request.form.get("name"),
            subject_type=request.form.get("subject_type"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("timetables.faculty_and_subjects", error=str(exc)))
    return redirect(url_for("timetables.faculty_and_subjects", message="Subject created."))


@timetables_bp.get("/timetables/exceptions")
@permission_required("timetable.manage")
def exceptions_index():
    """Manage holidays, cancellations, substitutions, and batch exceptions."""
    branches, sections = get_allowed_branches_and_sections()
    return render_template(
        "timetables/exceptions.html",
        exceptions=list_exceptions(),
        exception_types=EXCEPTION_TYPES,
        branches=branches,
        sections=sections,
        labs=get_labs_for_user(g.current_user),
        faculty_list=list_faculty(active_only=True),
        entries=list(get_db()["timetable_entries"].find({}).limit(100)),
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@timetables_bp.post("/timetables/exceptions")
@permission_required("timetable.manage")
def exceptions_create():
    """Create a timetable exception."""
    try:
        create_exception(
            exception_type=request.form.get("exception_type"),
            start_date=request.form.get("start_date"),
            end_date=request.form.get("end_date"),
            scope=request.form.get("scope", "all"),
            branch=request.form.get("branch", ""),
            section=request.form.get("section", ""),
            lab_code=request.form.get("lab_code", ""),
            entry_id=request.form.get("entry_id", ""),
            substitute_faculty_id=request.form.get("substitute_faculty_id", ""),
            batch=request.form.get("batch", ""),
            reason=request.form.get("reason", ""),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("timetables.exceptions_index", error=str(exc)))
    return redirect(url_for("timetables.exceptions_index", message="Exception saved."))


@timetables_bp.post("/timetables/exceptions/<exc_id>/delete")
@permission_required("timetable.manage")
def exceptions_delete(exc_id: str):
    """Delete a timetable exception."""
    if ObjectId.is_valid(exc_id):
        get_db()["timetable_exceptions"].delete_one({"_id": ObjectId(exc_id)})
        log_event(
            actor_id=g.current_user.get("_id"),
            action="timetable_exception_deleted",
            target=exc_id,
            ip=request.remote_addr,
            outcome="success",
        )
    return redirect(url_for("timetables.exceptions_index", message="Exception deleted."))
