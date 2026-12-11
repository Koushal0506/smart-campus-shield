"""Admin routes for student registrations, enrollment credentials, releases, and downloads."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, request, url_for

from app.models.student import (
    get_student_analytics,
    list_enrollment_credentials,
    list_students,
)
from app.security.decorators import permission_required
from app.security.validators import ValidationError
from app.services.device_service import get_allowed_branches_and_sections
from app.services.release_service import (
    get_platform_releases_overview,
    list_download_records,
    sync_local_releases,
)
from app.services.student_service import (
    revoke_student_enrollment_credential,
    set_student_active_status,
    verify_student_identity,
)

admin_students_bp = Blueprint("admin_students", __name__, url_prefix="/admin/students")


@admin_students_bp.get("")
@permission_required("users.manage")
def students_index():
    """Render student registrations, analytics, enrollment credentials, releases, and downloads."""
    search = request.args.get("q", "").strip()
    branch = request.args.get("branch", "").strip()
    section = request.args.get("section", "").strip()
    os_platform = request.args.get("os", "").strip()
    status = request.args.get("status", "").strip()

    students = list_students(
        search=search,
        branch=branch,
        section=section,
        os_platform=os_platform,
        status=status,
    )
    analytics = get_student_analytics()
    credentials = list_enrollment_credentials()
    platforms = get_platform_releases_overview()
    downloads = list_download_records(limit=50)
    branches, sections = get_allowed_branches_and_sections()

    return render_template(
        "admin_students.html",
        students=students,
        analytics=analytics,
        credentials=credentials,
        platforms=platforms,
        downloads=downloads,
        branches=branches,
        sections=sections,
        filters={
            "q": search,
            "branch": branch,
            "section": section,
            "os": os_platform,
            "status": status,
        },
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@admin_students_bp.post("/<user_id>/toggle-active")
@permission_required("users.manage")
def student_toggle_active(user_id: str):
    """Activate or deactivate a student registration."""
    make_active = request.form.get("action") == "activate"
    try:
        set_student_active_status(
            user_id,
            is_active=make_active,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("admin_students.students_index", error=str(exc)))
    return redirect(
        url_for(
            "admin_students.students_index",
            message=f"Student {user_id} {'activated' if make_active else 'deactivated'}.",
        )
    )


@admin_students_bp.post("/<user_id>/verify")
@permission_required("users.manage")
def student_verify(user_id: str):
    """Approve or reject student identity verification."""
    status_val = request.form.get("verification_status", "verified")
    try:
        verify_student_identity(
            user_id,
            verification_status=status_val,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("admin_students.students_index", error=str(exc)))
    return redirect(
        url_for(
            "admin_students.students_index",
            message=f"Student {user_id} verification set to {status_val}.",
        )
    )


@admin_students_bp.post("/credentials/<credential_id>/revoke")
@permission_required("users.manage")
def credential_revoke(credential_id: str):
    """Revoke an enrollment credential immediately."""
    try:
        revoke_student_enrollment_credential(
            credential_id,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("admin_students.students_index", error=str(exc)))
    return redirect(
        url_for("admin_students.students_index", message=f"Enrollment credential {credential_id} revoked.")
    )


@admin_students_bp.post("/releases/sync")
@permission_required("users.manage")
def releases_sync():
    """Scan server/releases/ and register verified installers."""
    synced = sync_local_releases()
    return redirect(
        url_for(
            "admin_students.students_index",
            message=f"Synced {len(synced)} active software release(s).",
        )
    )
