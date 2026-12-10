"""Device command issuance, bulk warning, cancellation, and command history routes."""

from __future__ import annotations

from flask import Blueprint, g, redirect, render_template, request, url_for

from app.extensions import limiter
from app.security.decorators import login_required_custom
from app.security.permissions import role_has_permission
from app.security.validators import ValidationError, is_safe_next_url
from app.services.audit_service import log_event
from app.services.command_service import (
    ALLOWED_COMMAND_TYPES,
    COMMAND_STATUSES,
    cancel_command,
    issue_bulk_warn,
    issue_command,
    list_commands_filtered,
)
from app.services.lab_service import get_labs_for_user

commands_bp = Blueprint("commands", __name__)


def _user_rate_key() -> str:
    uid = getattr(g, "current_user", {}).get("_id") if hasattr(g, "current_user") else None
    return f"cmd_user:{uid or request.remote_addr}"


def _device_rate_key() -> str:
    dev = request.form.get("device_id") or ""
    return f"cmd_dev:{dev.strip()[:64] or request.remote_addr}"


@commands_bp.get("/commands")
@login_required_custom
def commands_index():
    """Render filtered, paginated command history and bulk-warn / emergency-unlock controls."""
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    device_id = request.args.get("device_id", "")
    ctype = request.args.get("type", "")
    status = request.args.get("status", "")

    result = list_commands_filtered(
        g.current_user,
        device_id=device_id,
        command_type=ctype,
        status=status,
        page=page,
    )
    can_block = role_has_permission(g.current_user.get("role"), "commands.block_domain")
    return render_template(
        "commands/index.html",
        commands=result["items"],
        total=result["total"],
        page=result["page"],
        total_pages=result["total_pages"],
        command_types=ALLOWED_COMMAND_TYPES,
        statuses=COMMAND_STATUSES,
        labs=get_labs_for_user(g.current_user),
        can_block=can_block,
        filters={"device_id": device_id, "type": ctype, "status": status},
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@commands_bp.post("/commands/issue")
@login_required_custom
@limiter.limit("20 per minute", key_func=_user_rate_key)
@limiter.limit("10 per minute", key_func=_device_rate_key)
def commands_issue():
    """Issue a single whitelisted device command with backend validation and RBAC."""
    device_id = request.form.get("device_id", "")
    ctype = request.form.get("type", "")
    next_url = request.form.get("next", "")
    redirect_target = next_url if is_safe_next_url(next_url) else url_for("commands.commands_index")

    raw_params: dict = {}
    if ctype == "warn":
        raw_params["message"] = request.form.get("message")
    elif ctype == "kill_process":
        raw_params["process_name"] = request.form.get("process_name")
    elif ctype == "lock":
        raw_params["duration_minutes"] = request.form.get("duration_minutes")
    elif ctype in {"block_domain", "unblock_domain"}:
        raw_params["domain"] = request.form.get("domain")

    try:
        cmd = issue_command(
            device_id=device_id,
            command_type=ctype,
            raw_params=raw_params,
            incident_id=request.form.get("incident_id"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=str(device_id),
            ip=request.remote_addr,
            outcome="denied",
            details={"command_type": ctype, "reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        sep = "&" if "?" in redirect_target else "?"
        return redirect(f"{redirect_target}{sep}error={exc}")

    sep = "&" if "?" in redirect_target else "?"
    return redirect(f"{redirect_target}{sep}message=Command+{cmd['command_id']}+queued.")


@commands_bp.post("/commands/bulk-warn")
@login_required_custom
@limiter.limit("5 per minute", key_func=_user_rate_key)
def commands_bulk_warn():
    """Send a warning banner to all active devices in an authorized lab."""
    try:
        issued = issue_bulk_warn(
            lab_code=request.form.get("lab_code"),
            message=request.form.get("message"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        return redirect(url_for("commands.commands_index", error=str(exc)))

    return redirect(
        url_for("commands.commands_index", message=f"Bulk warning queued for {len(issued)} device(s).")
    )


@commands_bp.post("/commands/<command_id>/cancel")
@login_required_custom
def commands_cancel(command_id: str):
    """Cancel a pending command."""
    try:
        ok = cancel_command(command_id, actor_user=g.current_user, ip_address=request.remote_addr)
    except PermissionError as exc:
        return render_template("error.html", status_code=403, message=str(exc)), 403
    if not ok:
        return redirect(url_for("commands.commands_index", error="Command is not pending or not found."))
    return redirect(url_for("commands.commands_index", message="Command cancelled."))
