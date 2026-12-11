"""Lab and device management web routes."""

from __future__ import annotations

from datetime import datetime, timezone
from flask import Blueprint, current_app, g, jsonify, redirect, render_template, request, url_for

from app.extensions import csrf, limiter
from app.models.db import get_db
from app.models.student import create_enrollment_credential, revoke_enrollment_credential
from app.security.decorators import permission_required
from app.security.permissions import role_has_permission
from app.security.validators import ValidationError, require_string
from app.services.activity_service import (
    get_top_apps_and_domains,
    parse_optional_iso_date,
    query_device_activity,
)
from app.services.audit_service import log_event
from app.services.command_service import list_commands_filtered
from app.services.device_service import (
    clear_device_tamper,
    compute_device_health,
    get_allowed_branches_and_sections,
    get_device_for_user,
    get_system_retention_and_version_settings,
    list_devices_filtered,
    regenerate_device_api_key,
    register_device,
    set_device_active_status,
    soft_delete_device,
    update_device_metadata,
    update_system_retention_and_version_settings,
)
from app.services.lab_service import create_lab, delete_lab, get_labs_for_user, update_lab
from app.services.release_service import get_platform_releases_overview, sync_local_releases
from app.services.student_service import enroll_device_with_credential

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
    """Display device metadata, live health panel, activity tab, and management actions."""
    try:
        device = get_device_for_user(device_id, g.current_user)
    except PermissionError as exc:
        return _forbidden(str(exc), device_id)
    except ValidationError as exc:
        return render_template("error.html", status_code=404, message=str(exc)), 404

    start_raw = request.args.get("start", "")
    end_raw = request.args.get("end", "")
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    date_error = None
    start_dt = None
    end_dt = None
    try:
        start_dt = parse_optional_iso_date(start_raw)
        end_dt = parse_optional_iso_date(end_raw, end_of_day=True)
    except ValidationError as exc:
        date_error = str(exc)

    health = compute_device_health(device)
    activity_data = query_device_activity(
        device["device_id"],
        start_dt=start_dt,
        end_dt=end_dt,
        page=page,
    )
    top_summary = get_top_apps_and_domains(device["device_id"])
    labs = get_labs_for_user(g.current_user)
    branches, sections = get_allowed_branches_and_sections()
    can_manage = role_has_permission(g.current_user.get("role"), "devices.manage")
    can_block = role_has_permission(g.current_user.get("role"), "commands.block_domain")
    device_commands = list_commands_filtered(
        g.current_user, device_id=device["device_id"], page=1, per_page=10
    )["items"]
    db = get_db()
    recent_incidents = list(
        db["incidents"]
        .find({"device_id": device["device_id"]})
        .sort("created_at", -1)
        .limit(15)
    )
    restricted_website_count = db["incidents"].count_documents(
        {"device_id": device["device_id"], "domain": {"$nin": [None, ""]}}
    )
    unauthorized_app_count = db["incidents"].count_documents(
        {"device_id": device["device_id"], "app_name": {"$nin": [None, ""]}, "domain": {"$in": [None, ""]}}
    )
    enrollment_info = None
    if device.get("enrollment_credential_id"):
        enrollment_info = db["enrollment_credentials"].find_one(
            {"credential_id": device["enrollment_credential_id"]},
            {"key_hash": 0},
        )
    return render_template(
        "devices/detail.html",
        device=device,
        health=health,
        activity_data=activity_data,
        top_summary=top_summary,
        device_commands=device_commands,
        recent_incidents=recent_incidents,
        restricted_website_count=restricted_website_count,
        unauthorized_app_count=unauthorized_app_count,
        enrollment_info=enrollment_info,
        date_filters={"start": start_raw, "end": end_raw},
        labs=labs,
        branches=branches,
        sections=sections,
        can_manage=can_manage,
        can_block=can_block,
        error=request.args.get("error") or date_error,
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


@devices_bp.post("/devices/<device_id>/clear-tamper")
@permission_required("devices.manage")
def device_clear_tamper(device_id: str):
    """Clear tamper flags on a device and record an audit event."""
    try:
        clear_device_tamper(
            device_id,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        return _forbidden(str(exc), device_id)
    except ValidationError as exc:
        return redirect(url_for("devices.device_detail", device_id=device_id, error=str(exc)))

    return redirect(url_for("devices.device_detail", device_id=device_id, message="Tamper flags cleared."))


# ---------------------------------------------------------------------------
# Device Activity & Health Read APIs (Session-Authenticated)
# ---------------------------------------------------------------------------


@devices_bp.get("/api/devices/<device_id>/activity")
@permission_required("devices.view")
@limiter.limit("60 per minute")
def api_device_activity(device_id: str):
    """Return paginated activity samples for a device with optional date filters."""
    try:
        device = get_device_for_user(device_id, g.current_user)
        start_dt = parse_optional_iso_date(request.args.get("start"))
        end_dt = parse_optional_iso_date(request.args.get("end"), end_of_day=True)
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    except ValidationError as exc:
        code = 404 if "not found" in str(exc).lower() else 400
        return jsonify({"ok": False, "error": str(exc)}), code

    try:
        page = max(1, int(request.args.get("page", "1")))
        per_page = min(max(1, int(request.args.get("per_page", "20"))), 100)
    except ValueError:
        return jsonify({"ok": False, "error": "Pagination parameters must be integers."}), 400

    data = query_device_activity(
        device["device_id"],
        start_dt=start_dt,
        end_dt=end_dt,
        page=page,
        per_page=per_page,
    )
    return jsonify({"ok": True, "data": data}), 200


@devices_bp.get("/api/devices/<device_id>/top")
@permission_required("devices.view")
@limiter.limit("60 per minute")
def api_device_top(device_id: str):
    """Return top apps and top registrable domains for a device."""
    try:
        device = get_device_for_user(device_id, g.current_user)
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404

    return jsonify({"ok": True, "data": get_top_apps_and_domains(device["device_id"])}), 200


@devices_bp.get("/api/devices/<device_id>/health")
@permission_required("devices.view")
@limiter.limit("60 per minute")
def api_device_health(device_id: str):
    """Return computed health summary for a device."""
    try:
        device = get_device_for_user(device_id, g.current_user)
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404

    return jsonify({"ok": True, "data": compute_device_health(device)}), 200


# ---------------------------------------------------------------------------
# Admin Retention & Agent Version Settings
# ---------------------------------------------------------------------------


@devices_bp.route("/admin/settings", methods=["GET", "POST"])
@permission_required("settings.manage")
def admin_settings():
    """View and update activity retention days (7-365) and min expected agent version."""
    if request.method == "GET":
        cfg = get_system_retention_and_version_settings()
        return render_template(
            "admin_settings.html",
            cfg=cfg,
            error=request.args.get("error"),
            message=request.args.get("message"),
        )

    try:
        update_system_retention_and_version_settings(
            retention_days=request.form.get("activity_retention_days"),
            min_agent_version=request.form.get("min_agent_version"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        cfg = get_system_retention_and_version_settings()
        return render_template("admin_settings.html", cfg=cfg, error=str(exc), message=None), 400

    return redirect(url_for("devices.admin_settings", message="Settings updated and TTL index synchronized."))


# ---------------------------------------------------------------------------
# Downloads & Installation Center + Device Enrollment APIs
# ---------------------------------------------------------------------------


def _public_api_base_url() -> str:
    configured = str(current_app.config.get("APP_BASE_URL") or "").strip().rstrip("/")
    if configured and "127.0.0.1" not in configured and "localhost" not in configured:
        return configured
    return request.url_root.rstrip("/")


@devices_bp.get("/downloads-center")
@permission_required("devices.view")
def downloads_center():
    """Render the Device Installation & Download Center."""
    sync_local_releases()
    platforms = get_platform_releases_overview()
    win_meta = next((p for p in platforms if p["platform"] == "windows"), None)
    labs = get_labs_for_user(g.current_user)
    branches, sections = get_allowed_branches_and_sections()
    can_manage = role_has_permission(g.current_user.get("role"), "devices.manage")
    return render_template(
        "devices/download_center.html",
        platforms=platforms,
        win_meta=win_meta,
        labs=labs,
        branches=branches,
        sections=sections,
        can_manage=can_manage,
        server_api_url=_public_api_base_url(),
    )


def _serialize_device_row(d: dict, db) -> dict:
    health = compute_device_health(d)
    last_act = db["activity"].find_one(
        {"device_id": d["device_id"]},
        sort=[("timestamp", -1)],
    )
    if d.get("status") != "active":
        ui_status = "inactive"
    elif d.get("tamper_suspected"):
        ui_status = "unauthorized"
    elif d.get("last_seen_at") is None:
        ui_status = "pending_enrollment"
    elif d.get("online_status") == "online":
        ui_status = "online"
    else:
        ui_status = "offline"

    return {
        "device_id": d.get("device_id"),
        "hostname": d.get("hostname_reported") or d.get("hostname"),
        "registered_name": d.get("hostname"),
        "assigned_user": d.get("student_user_id") or None,
        "branch": d.get("branch") or "",
        "section": d.get("section") or "",
        "lab_code": d.get("lab_code") or "",
        "os_platform": d.get("os_platform") or "windows",
        "agent_version": d.get("agent_version") or None,
        "ip_address": d.get("ip_address") or None,
        "last_heartbeat": d.get("last_seen_at").isoformat() if d.get("last_seen_at") else None,
        "online_status": d.get("online_status"),
        "status": ui_status,
        "installation_status": "installed" if d.get("last_seen_at") else "pending",
        "health": health.get("health_state"),
        "last_activity": {
            "app_name": last_act.get("app_name"),
            "domain": last_act.get("domain"),
            "timestamp": last_act.get("timestamp").isoformat() if last_act and last_act.get("timestamp") else None,
        }
        if last_act
        else None,
    }


@devices_bp.get("/api/devices")
@permission_required("devices.view")
@limiter.limit("60 per minute")
def api_devices_list():
    """Return real registered devices from MongoDB scoped to the authenticated user."""
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    result = list_devices_filtered(
        g.current_user,
        lab_code=request.args.get("lab"),
        branch=request.args.get("branch"),
        section=request.args.get("section"),
        online_status=request.args.get("status"),
        active_filter=request.args.get("active"),
        search=request.args.get("q"),
        page=page,
        per_page=50,
    )
    db = get_db()
    items = [_serialize_device_row(d, db) for d in result["items"]]
    return jsonify({"ok": True, "devices": items, "total": result["total"], "page": result["page"]}), 200


@devices_bp.get("/api/devices/<device_id>")
@permission_required("devices.view")
@limiter.limit("60 per minute")
def api_device_detail(device_id: str):
    """Return full real device details, health, incidents, and enrollment info."""
    try:
        device = get_device_for_user(device_id, g.current_user)
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404

    db = get_db()
    row = _serialize_device_row(device, db)
    row["health_detail"] = compute_device_health(device)
    row["incidents_count"] = db["incidents"].count_documents({"device_id": device["device_id"]})
    row["restricted_website_count"] = db["incidents"].count_documents(
        {"device_id": device["device_id"], "domain": {"$nin": [None, ""]}}
    )
    row["unauthorized_app_count"] = db["incidents"].count_documents(
        {"device_id": device["device_id"], "app_name": {"$nin": [None, ""]}, "domain": {"$in": [None, ""]}}
    )
    if device.get("enrollment_credential_id"):
        enc = db["enrollment_credentials"].find_one(
            {"credential_id": device["enrollment_credential_id"]},
            {"_id": 0, "key_hash": 0},
        )
        row["enrollment_info"] = enc
    else:
        row["enrollment_info"] = None
    return jsonify({"ok": True, "device": row}), 200


@devices_bp.post("/api/devices/enroll")
@csrf.exempt
@limiter.limit("15 per minute")
def api_devices_enroll():
    """Authenticate an enrollment token and register a Windows/Linux device in MongoDB."""
    payload = request.get_json(silent=True) or {}
    try:
        device, raw_api_key, student = enroll_device_with_credential(
            enrollment_token=payload.get("enrollment_token"),
            hostname=payload.get("hostname"),
            os_platform=payload.get("os_platform", "windows"),
            lab_code=payload.get("lab_code", "GENERAL"),
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 401

    return (
        jsonify(
            {
                "ok": True,
                "device_id": device["device_id"],
                "api_key": raw_api_key,
                "user_id": student.get("user_id"),
                "lab_code": device.get("lab_code"),
            }
        ),
        201,
    )


@devices_bp.get("/api/devices/enrollment-tokens")
@permission_required("devices.view")
@limiter.limit("60 per minute")
def api_list_enrollment_tokens():
    """List enrollment tokens without exposing secret hashes or plaintext tokens."""
    db = get_db()
    now = datetime.now(timezone.utc)
    rows = []
    for doc in db["enrollment_credentials"].find({}, {"key_hash": 0}).sort("created_at", -1).limit(50):
        exp = doc.get("expires_at")
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if not doc.get("is_active", False) or doc.get("revoked_at"):
            status = "revoked"
        elif exp is not None and exp <= now:
            status = "expired"
        elif int(doc.get("used_count", 0)) >= int(doc.get("max_uses", 1)):
            status = "exhausted"
        else:
            status = "active"
        rows.append(
            {
                "credential_id": doc.get("credential_id"),
                "key_prefix": doc.get("key_prefix"),
                "user_id": doc.get("user_id") or None,
                "token_scope": doc.get("token_scope", "student"),
                "lab_code": doc.get("lab_code") or "GENERAL",
                "branch": doc.get("branch") or "",
                "section": doc.get("section") or "",
                "used_count": int(doc.get("used_count", 0)),
                "max_uses": int(doc.get("max_uses", 1)),
                "expires_at": exp.isoformat() if exp else None,
                "created_at": doc.get("created_at").isoformat() if doc.get("created_at") else None,
                "status": status,
            }
        )
    return jsonify({"ok": True, "tokens": rows}), 200


@devices_bp.post("/api/devices/enrollment-tokens")
@permission_required("devices.manage")
@limiter.limit("20 per minute")
def api_create_enrollment_token():
    """Generate a short-lived device enrollment token (plaintext returned once)."""
    payload = request.get_json(silent=True) or {}
    try:
        ttl_hours = int(payload.get("ttl_hours", 24))
        max_uses = int(payload.get("max_uses", 1))
        if ttl_hours < 1 or ttl_hours > 168:
            raise ValidationError("ttl_hours must be between 1 and 168.")
        if max_uses < 1 or max_uses > 50:
            raise ValidationError("max_uses must be between 1 and 50.")
        lab_code = require_string(payload.get("lab_code") or "GENERAL", "lab_code", min_len=1, max_len=64).upper()
        branch = str(payload.get("branch") or "").strip().upper()[:32]
        section = str(payload.get("section") or "").strip().upper()[:32]
        assigned_uid = str(payload.get("user_id") or "").strip().upper()[:32]
    except (TypeError, ValueError) as exc:
        return jsonify({"ok": False, "error": "Invalid numeric parameter."}), 400
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    doc, raw_token = create_enrollment_credential(
        user_id=assigned_uid,
        ttl_hours=ttl_hours,
        max_uses=max_uses,
        created_by=g.current_user.get("email"),
        token_scope="admin_device",
        lab_code=lab_code,
        branch=branch,
        section=section,
    )
    log_event(
        actor_id=g.current_user.get("_id"),
        action="enrollment_token_created",
        target=doc["credential_id"],
        ip=request.remote_addr,
        outcome="success",
        details={"lab_code": lab_code, "ttl_hours": ttl_hours, "max_uses": max_uses},
    )
    return (
        jsonify(
            {
                "ok": True,
                "credential_id": doc["credential_id"],
                "token": raw_token,
                "key_prefix": doc["key_prefix"],
                "lab_code": lab_code,
                "expires_at": doc["expires_at"].isoformat(),
                "max_uses": max_uses,
                "server_url": _public_api_base_url(),
            }
        ),
        201,
    )


@devices_bp.delete("/api/devices/enrollment-tokens/<token_id>")
@permission_required("devices.manage")
@limiter.limit("30 per minute")
def api_revoke_enrollment_token(token_id: str):
    """Revoke an unused or active device enrollment token immediately."""
    updated = revoke_enrollment_credential(
        token_id,
        revoked_by=g.current_user.get("email") or "admin",
    )
    if updated is None:
        return jsonify({"ok": False, "error": "Enrollment token not found."}), 404
    log_event(
        actor_id=g.current_user.get("_id"),
        action="enrollment_token_revoked",
        target=updated["credential_id"],
        ip=request.remote_addr,
        outcome="success",
    )
    return jsonify({"ok": True, "credential_id": updated["credential_id"], "status": "revoked"}), 200
