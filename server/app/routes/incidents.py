"""Incident management web routes and polling fallback API."""

from __future__ import annotations

from datetime import datetime
from flask import Blueprint, g, jsonify, redirect, render_template, request, url_for

from app.extensions import limiter
from app.models.db import get_db
from app.security.decorators import login_required_custom, roles_required
from app.security.permissions import role_has_permission
from app.security.validators import ValidationError
from app.services.audit_service import log_event
from app.services.detection_service import RESTRICTED_CATEGORIES
from app.services.device_service import get_allowed_branches_and_sections
from app.services.incident_service import (
    INCIDENT_STATUSES,
    get_incident_detail_context,
    get_incident_for_user,
    list_incidents_filtered,
    reassign_incident,
    transition_incident_status,
)
from app.services.lab_service import get_labs_for_user
from app.services.user_service import list_users

incidents_bp = Blueprint("incidents", __name__)


def _require_incident_view_permission() -> bool:
    role = g.current_user.get("role")
    return role_has_permission(role, "incidents.view_all") or role_has_permission(
        role, "incidents.view_assigned"
    )


@incidents_bp.get("/incidents")
@login_required_custom
def incidents_list():
    """Render filtered, paginated incident list scoped to the current user's role."""
    if not _require_incident_view_permission():
        return render_template("error.html", status_code=403, message="Permission denied."), 403

    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    filters = {
        "status": request.args.get("status", ""),
        "category": request.args.get("category", ""),
        "lab": request.args.get("lab", ""),
        "branch": request.args.get("branch", ""),
        "section": request.args.get("section", ""),
        "severity": request.args.get("severity", ""),
        "assignee": request.args.get("assignee", ""),
        "start_date": request.args.get("start_date", ""),
        "end_date": request.args.get("end_date", ""),
        "q": request.args.get("q", ""),
    }

    result = list_incidents_filtered(
        g.current_user,
        status=filters["status"],
        category=filters["category"],
        lab_code=filters["lab"],
        branch=filters["branch"],
        section=filters["section"],
        severity=filters["severity"],
        assignee=filters["assignee"],
        start_date=filters["start_date"],
        end_date=filters["end_date"],
        search=filters["q"],
        page=page,
    )
    branches, sections = get_allowed_branches_and_sections()
    return render_template(
        "incidents/list.html",
        incidents=result["items"],
        total=result["total"],
        page=result["page"],
        total_pages=result["total_pages"],
        filters=filters,
        statuses=INCIDENT_STATUSES,
        categories=RESTRICTED_CATEGORIES,
        severities=("low", "medium", "high", "critical"),
        labs=get_labs_for_user(g.current_user),
        branches=branches,
        sections=sections,
        users=list_users(),
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@incidents_bp.get("/incidents/<incident_id>")
@login_required_custom
def incident_detail(incident_id: str):
    """Display full incident details, timeline, assignment, and lifecycle controls."""
    if not _require_incident_view_permission():
        return render_template("error.html", status_code=403, message="Permission denied."), 403

    try:
        inc = get_incident_for_user(incident_id, g.current_user)
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=incident_id,
            ip=request.remote_addr,
            outcome="denied",
            details={"reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        return render_template("error.html", status_code=404, message=str(exc)), 404

    ctx = get_incident_detail_context(inc)
    is_admin = g.current_user.get("role") in {"super_admin", "college_admin"}
    return render_template(
        "incidents/detail.html",
        inc=inc,
        timeline=ctx["timeline"],
        email_logs=ctx["email_logs"],
        commands=ctx["commands"],
        statuses=INCIDENT_STATUSES,
        is_admin=is_admin,
        users=list_users() if is_admin else [],
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@incidents_bp.post("/incidents/<incident_id>/transition")
@login_required_custom
def incident_transition(incident_id: str):
    """Transition incident lifecycle status with backend validation and audit logging."""
    try:
        transition_incident_status(
            incident_id,
            new_status=request.form.get("status"),
            resolution_notes=request.form.get("resolution_notes", ""),
            force=request.form.get("force") == "on",
            add_training_feedback=request.form.get("add_training_feedback") == "on",
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=incident_id,
            ip=request.remote_addr,
            outcome="denied",
            details={"reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        return redirect(url_for("incidents.incident_detail", incident_id=incident_id, error=str(exc)))

    return redirect(url_for("incidents.incident_detail", incident_id=incident_id, message="Incident updated."))


@incidents_bp.post("/incidents/<incident_id>/reassign")
@roles_required("super_admin", "college_admin")
def incident_reassign(incident_id: str):
    """Admin-only incident reassignment with reassignment_history tracking."""
    try:
        reassign_incident(
            incident_id,
            assignee_user_id=request.form.get("assignee_user_id"),
            reason=request.form.get("reason"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("incidents.incident_detail", incident_id=incident_id, error=str(exc)))

    return redirect(url_for("incidents.incident_detail", incident_id=incident_id, message="Incident reassigned."))


@incidents_bp.post("/incidents/<incident_id>/false-positive-exception")
@roles_required("super_admin", "college_admin")
def incident_false_positive_exception(incident_id: str):
    """Mark incident false_positive, add safe training feedback, and whitelist its domain for the lab."""
    from app.services.detection_service import add_lab_whitelist

    try:
        inc = get_incident_for_user(incident_id, g.current_user)
        updated = transition_incident_status(
            incident_id,
            new_status="false_positive",
            resolution_notes=request.form.get("resolution_notes") or "Marked false positive with lab domain exception.",
            add_training_feedback=True,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
        dom = str(inc.get("domain") or "").strip().lower()
        if dom and inc.get("lab_code"):
            add_lab_whitelist(inc["lab_code"], "domain", dom, subject="admin-exception")
    except (ValidationError, PermissionError) as exc:
        return redirect(url_for("incidents.incident_detail", incident_id=incident_id, error=str(exc)))

    return redirect(
        url_for(
            "incidents.incident_detail",
            incident_id=str(updated["_id"]),
            message="Marked false positive, added safe training sample, and whitelisted domain.",
        )
    )


@incidents_bp.get("/api/incidents/poll")
@login_required_custom
@limiter.limit("60 per minute")
def api_incidents_poll():
    """Polling fallback returning recent scoped incidents for clients without SocketIO."""
    if not _require_incident_view_permission():
        return jsonify({"ok": False, "error": "Permission denied."}), 403

    since_raw = request.args.get("since", "").strip()
    result = list_incidents_filtered(g.current_user, page=1, per_page=20)
    items_out = []
    for inc in result["items"]:
        created = inc.get("created_at")
        if since_raw and isinstance(created, datetime):
            try:
                since_dt = datetime.fromisoformat(since_raw.replace("Z", "+00:00"))
                if created <= since_dt:
                    continue
            except ValueError:
                pass
        items_out.append(
            {
                "incident_id": str(inc["_id"]),
                "device_id": inc.get("device_id"),
                "lab_code": inc.get("lab_code", ""),
                "category": inc.get("category"),
                "severity": inc.get("severity"),
                "risk_score": inc.get("risk_score"),
                "status": inc.get("status"),
                "assignment_source": inc.get("assignment_source"),
                "assigned_to_name": inc.get("assigned_to_name", ""),
                "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(created, datetime) else None,
            }
        )
    return jsonify({"ok": True, "incidents": items_out}), 200
