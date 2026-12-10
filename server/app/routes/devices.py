"""Lab and device management web routes."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, request, url_for

from app.security.decorators import permission_required
from app.security.permissions import role_has_permission
from app.security.validators import ValidationError
from app.services.audit_service import log_event
from app.services.device_service import (
    get_allowed_branches_and_sections,
    get_device_for_user,
    list_devices_filtered,
    regenerate_device_api_key,
    register_device,
    set_device_active_status,
    soft_delete_device,
    update_device_metadata,
)
from app.services.lab_service import create_lab, delete_lab, get_labs_for_user, update_lab

devices_bp = Blueprint("devices", __name__)


def _forbidden(message: str, target: str):
    log_event(
        actor_id=g.current_user.get("_id"),
        action="permission_denied",
        target=target,
        ip=request.remote_addr,
        outcome="denied",
        details={"reason": message},
    )
    return render_template("error.html", status_code=403, message=message), 403


# ---------------------------------------------------------------------------
# Labs CRUD
# ---------------------------------------------------------------------------


@devices_bp.get("/labs")
@permission_required("devices.manage")
def labs_list():
    """Display lab directory and creation/edit forms."""
    labs = get_labs_for_user(g.current_user)
    return render_template(
        "labs.html",
        labs=labs,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@devices_bp.post("/labs")
@permission_required("devices.manage")
def labs_create():
    """Create a new lab."""
    try:
        create_lab(
            name=request.form.get("name"),
            building=request.form.get("building"),
            room=request.form.get("room"),
            notes=request.form.get("notes", ""),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return (
            render_template(
                "labs.html",
                labs=get_labs_for_user(g.current_user),
                error=str(exc),
                message=None,
            ),
            400,
        )
    return redirect(url_for("devices.labs_list", message="Lab created."))


@devices_bp.post("/labs/<lab_id>/update")
@permission_required("devices.manage")
def labs_update(lab_id: str):
    """Update an existing lab."""
    try:
        update_lab(
            lab_id,
            name=request.form.get("name"),
            building=request.form.get("building"),
            room=request.form.get("room"),
            notes=request.form.get("notes", ""),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return redirect(url_for("devices.labs_list", error=str(exc)))
    return redirect(url_for("devices.labs_list", message="Lab updated."))


@devices_bp.post("/labs/<lab_id>/delete")
@permission_required("devices.manage")
def labs_delete(lab_id: str):
    """Soft-delete a lab."""
    try:
        delete_lab(lab_id, actor_user=g.current_user, ip_address=request.remote_addr)
    except ValidationError as exc:
        return redirect(url_for("devices.labs_list", error=str(exc)))
    return redirect(url_for("devices.labs_list", message="Lab deleted."))


# ---------------------------------------------------------------------------
# Devices Registration, Filtering, Detail & Key Lifecycle
# ---------------------------------------------------------------------------


@devices_bp.get("/devices")
@permission_required("devices.view")
def devices_list():
    """List devices with search, multi-filter, and pagination."""
    page_raw = request.args.get("page", "1")
    try:
        page = max(1, int(page_raw))
    except ValueError:
        page = 1

    search = request.args.get("q", "")
    lab_filter = request.args.get("lab", "")
    branch_filter = request.args.get("branch", "")
    section_filter = request.args.get("section", "")
    online_filter = request.args.get("status", "")
    active_filter = request.args.get("active", "")

    result = list_devices_filtered(
        g.current_user,
        search=search,
        lab_code=lab_filter,
        branch=branch_filter,
        section=section_filter,
        online_filter=online_filter,
        active_filter=active_filter,
        page=page,
    )
    labs = get_labs_for_user(g.current_user)
    branches, sections = get_allowed_branches_and_sections()
    can_manage = role_has_permission(g.current_user.get("role"), "devices.manage")

    return render_template(
        "devices/list.html",
        devices=result["items"],
        total=result["total"],
        page=result["page"],
        total_pages=result["total_pages"],
        labs=labs,
        branches=branches,
        sections=sections,
        can_manage=can_manage,
        filters={
            "q": search,
            "lab": lab_filter,
            "branch": branch_filter,
            "section": section_filter,
            "status": online_filter,
            "active": active_filter,
        },
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@devices_bp.post("/devices")
@permission_required("devices.manage")
def devices_register():
    """Register a new device and display its API key exactly once."""
    try:
        device, raw_key = register_device(
            hostname=request.form.get("hostname"),
            lab_code=request.form.get("lab_code"),
            branch=request.form.get("branch"),
            section=request.form.get("section"),
            notes=request.form.get("notes", ""),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        return _forbidden(str(exc), str(request.form.get("lab_code") or ""))
    except ValidationError as exc:
        return redirect(url_for("devices.devices_list", error=str(exc)))

    return render_template(
        "devices/key_once.html",
        device=device,
        raw_api_key=raw_key,
        regenerated=False,
    )


@devices_bp.get("/devices/<device_id>")
@permission_required("devices.view")
def device_detail(device_id: str):
    """Display device metadata, live status fields, and management actions."""
    try:
        device = get_device_for_user(device_id, g.current_user)
    except PermissionError as exc:
        return _forbidden(str(exc), device_id)
    except ValidationError as exc:
        return render_template("error.html", status_code=404, message=str(exc)), 404

    labs = get_labs_for_user(g.current_user)
    branches, sections = get_allowed_branches_and_sections()
    can_manage = role_has_permission(g.current_user.get("role"), "devices.manage")
    return render_template(
        "devices/detail.html",
        device=device,
        labs=labs,
        branches=branches,
        sections=sections,
        can_manage=can_manage,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@devices_bp.post("/devices/<device_id>/edit")
@permission_required("devices.manage")
def device_edit(device_id: str):
    """Edit mutable device metadata (lab, branch, section, notes)."""
    try:
        update_device_metadata(
            device_id,
            lab_code=request.form.get("lab_code"),
            branch=request.form.get("branch"),
            section=request.form.get("section"),
            notes=request.form.get("notes", ""),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        return _forbidden(str(exc), device_id)
    except ValidationError as exc:
        return redirect(url_for("devices.device_detail", device_id=device_id, error=str(exc)))
    return redirect(url_for("devices.device_detail", device_id=device_id, message="Device updated."))


@devices_bp.post("/devices/<device_id>/regenerate-key")
@permission_required("devices.manage")
def device_regenerate_key(device_id: str):
    """Regenerate a device API key, invalidating the old one immediately."""
    try:
        device, raw_key = regenerate_device_api_key(
            device_id,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        return _forbidden(str(exc), device_id)
    except ValidationError as exc:
        return redirect(url_for("devices.devices_list", error=str(exc)))

    return render_template(
        "devices/key_once.html",
        device=device,
        raw_api_key=raw_key,
        regenerated=True,
    )


@devices_bp.post("/devices/<device_id>/toggle-active")
@permission_required("devices.manage")
def device_toggle_active(device_id: str):
    """Deactivate or reactivate a device."""
    action = request.form.get("action", "deactivate")
    make_active = action == "activate"
    try:
        set_device_active_status(
            device_id,
            active=make_active,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        return _forbidden(str(exc), device_id)
    except ValidationError as exc:
        return redirect(url_for("devices.device_detail", device_id=device_id, error=str(exc)))

    msg = "Device reactivated." if make_active else "Device deactivated."
    return redirect(url_for("devices.device_detail", device_id=device_id, message=msg))


@devices_bp.post("/devices/<device_id>/delete")
@permission_required("devices.manage")
def device_delete(device_id: str):
    """Soft-delete a device."""
    try:
        soft_delete_device(
            device_id,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        return _forbidden(str(exc), device_id)
    except ValidationError as exc:
        return redirect(url_for("devices.devices_list", error=str(exc)))

    return redirect(url_for("devices.devices_list", message="Device deleted."))
