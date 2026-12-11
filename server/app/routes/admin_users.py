"""User administration, API key management, CSV bulk upload, and API v1 routes."""

from __future__ import annotations

from flask import (
    Blueprint,
    Response,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.models.api_credential import (
    create_api_credential,
    find_api_credential_by_id,
    list_api_credentials,
    regenerate_api_credential,
    revoke_api_credential,
)
from app.models.user import find_user_by_id, find_user_by_user_id
from app.security.api_key_auth import api_key_required
from app.security.decorators import permission_required
from app.security.permissions import ROLE_LABELS, VALID_ROLES
from app.security.validators import ValidationError
from app.services.audit_service import log_event
from app.services.bulk_user_service import (
    build_csv_template,
    build_upload_report_csv,
    process_bulk_user_csv,
)
from app.services.user_service import (
    create_user,
    delete_user_admin,
    list_users,
    update_user_admin,
)

admin_users_bp = Blueprint("admin_users", __name__, url_prefix="/admin/users")
api_v1_bp = Blueprint("api_v1", __name__, url_prefix="/api/v1")


def _creatable_roles(actor_role: str) -> list[str]:
    """Return roles that the current admin is permitted to assign."""
    if actor_role == "college_admin":
        return [r for r in VALID_ROLES if r != "super_admin"]
    return list(VALID_ROLES)


def _render_users_page(
    *,
    error: str | None = None,
    message: str | None = None,
    bulk_result: dict | None = None,
    status_code: int = 200,
):
    search = request.args.get("q", "").strip()
    role_filter = request.args.get("role", "").strip()
    status_filter = request.args.get("status", "").strip()

    users = list_users(search=search, role=role_filter, status=status_filter)
    credentials = list_api_credentials()
    roles = _creatable_roles(g.current_user.get("role", ""))

    return (
        render_template(
            "admin_users.html",
            users=users,
            roles=roles,
            all_roles=list(VALID_ROLES),
            role_labels=ROLE_LABELS,
            credentials=credentials,
            filters={"q": search, "role": role_filter, "status": status_filter},
            bulk_result=bulk_result,
            error=error or request.args.get("error"),
            message=message or request.args.get("message"),
        ),
        status_code,
    )


@admin_users_bp.get("")
@permission_required("users.manage")
def users_list():
    """List user accounts, search/filter, and show API credentials & CSV upload."""
    return _render_users_page()


@admin_users_bp.post("")
@permission_required("users.manage")
def users_create():
    """Create a new user account with automatic SCU-XXXX User ID."""
    email = request.form.get("email")
    name = request.form.get("name")
    role = request.form.get("role")
    password = request.form.get("password")
    must_change = request.form.get("must_change_password") == "on"

    try:
        created = create_user(
            email=email,
            name=name,
            role=role,
            password=password,
            must_change_password=must_change,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=str(email or ""),
            ip=request.remote_addr,
            outcome="denied",
            details={"reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        return _render_users_page(error=str(exc), status_code=400)

    return redirect(
        url_for("admin_users.users_list", message=f"User created ({created.get('user_id')}).")
    )


@admin_users_bp.post("/<user_id>/update")
@permission_required("users.manage")
def users_update(user_id: str):
    """Update a user's name, email, role, active status, or force password reset."""
    name = request.form.get("name")
    email = request.form.get("email")
    role = request.form.get("role")
    is_active = request.form.get("is_active") == "on"
    force_reset = request.form.get("force_password_reset") == "on"

    try:
        update_user_admin(
            user_id,
            name=name,
            email=email,
            role=role,
            is_active=is_active,
            force_password_reset=force_reset,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=user_id,
            ip=request.remote_addr,
            outcome="denied",
            details={"reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        return redirect(url_for("admin_users.users_list", error=str(exc)))

    return redirect(url_for("admin_users.users_list", message="User updated."))


@admin_users_bp.post("/<user_id>/delete")
@permission_required("users.manage")
def users_delete(user_id: str):
    """Soft-delete a user account so its SCU-XXXX ID is never reused."""
    try:
        deleted = delete_user_admin(
            user_id,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except PermissionError as exc:
        log_event(
            actor_id=g.current_user.get("_id"),
            action="permission_denied",
            target=user_id,
            ip=request.remote_addr,
            outcome="denied",
            details={"reason": str(exc)},
        )
        return render_template("error.html", status_code=403, message=str(exc)), 403
    except ValidationError as exc:
        return redirect(url_for("admin_users.users_list", error=str(exc)))

    return redirect(
        url_for("admin_users.users_list", message=f"User {deleted.get('user_id') or ''} deleted.")
    )


# ---------------------------------------------------------------------------
# API Key Management (api_credentials)
# ---------------------------------------------------------------------------


@admin_users_bp.post("/<user_id>/api-keys")
@permission_required("users.manage")
def api_key_generate(user_id: str):
    """Generate a new SC_API_* key for a user and display it once."""
    target = find_user_by_id(user_id) or find_user_by_user_id(user_id)
    if target is None or not target.get("user_id"):
        return redirect(url_for("admin_users.users_list", error="Target user not found."))
    if g.current_user.get("role") == "college_admin" and target.get("role") == "super_admin":
        return render_template("error.html", status_code=403, message="College Admin cannot manage Super Admin API keys."), 403

    label = (request.form.get("label") or f"API Key for {target['user_id']}").strip()
    cred, raw_key = create_api_credential(
        user_id=target["user_id"],
        label=label,
        created_by=str(g.current_user.get("_id") or ""),
    )
    log_event(
        actor_id=g.current_user.get("_id"),
        action="api_key_generated",
        target=target["user_id"],
        ip=request.remote_addr,
        outcome="success",
        details={"credential_id": cred["credential_id"]},
    )
    return render_template(
        "api_key_once.html",
        credential=cred,
        raw_api_key=raw_key,
        regenerated=False,
    )


@admin_users_bp.post("/api-keys/<credential_id>/regenerate")
@permission_required("users.manage")
def api_key_regenerate(credential_id: str):
    """Revoke an existing API credential and issue a replacement key once."""
    existing = find_api_credential_by_id(credential_id)
    if existing is None:
        return redirect(url_for("admin_users.users_list", error="API credential not found."))

    owner = find_user_by_user_id(existing.get("user_id", ""))
    if owner and g.current_user.get("role") == "college_admin" and owner.get("role") == "super_admin":
        return render_template("error.html", status_code=403, message="College Admin cannot manage Super Admin API keys."), 403

    res = regenerate_api_credential(
        credential_id,
        actor_id=str(g.current_user.get("_id") or ""),
    )
    if res is None:
        return redirect(url_for("admin_users.users_list", error="Failed to regenerate API key."))
    cred, raw_key = res
    log_event(
        actor_id=g.current_user.get("_id"),
        action="api_key_regenerated",
        target=existing.get("user_id"),
        ip=request.remote_addr,
        outcome="success",
        details={"old_credential_id": credential_id, "new_credential_id": cred["credential_id"]},
    )
    return render_template(
        "api_key_once.html",
        credential=cred,
        raw_api_key=raw_key,
        regenerated=True,
    )


@admin_users_bp.post("/api-keys/<credential_id>/revoke")
@permission_required("users.manage")
def api_key_revoke(credential_id: str):
    """Immediately revoke an active API key."""
    existing = find_api_credential_by_id(credential_id)
    if existing is None:
        return redirect(url_for("admin_users.users_list", error="API credential not found."))

    owner = find_user_by_user_id(existing.get("user_id", ""))
    if owner and g.current_user.get("role") == "college_admin" and owner.get("role") == "super_admin":
        return render_template("error.html", status_code=403, message="College Admin cannot revoke Super Admin API keys."), 403

    revoked = revoke_api_credential(
        credential_id,
        revoked_by=str(g.current_user.get("_id") or ""),
    )
    if revoked is None:
        return redirect(url_for("admin_users.users_list", error="API key is already revoked."))

    log_event(
        actor_id=g.current_user.get("_id"),
        action="api_key_revoked",
        target=existing.get("user_id"),
        ip=request.remote_addr,
        outcome="success",
        details={"credential_id": credential_id},
    )
    return redirect(url_for("admin_users.users_list", message=f"API key {credential_id} revoked."))


# ---------------------------------------------------------------------------
# CSV Bulk User Upload
# ---------------------------------------------------------------------------


@admin_users_bp.get("/bulk-template")
@permission_required("users.manage")
def bulk_csv_template():
    """Download the sample CSV template for bulk user upload."""
    content = build_csv_template()
    return Response(
        content,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=bulk_users_template.csv"},
    )


@admin_users_bp.post("/bulk-upload")
@permission_required("users.manage")
def bulk_csv_upload():
    """Upload and process a CSV file of users without overwriting existing accounts."""
    uploaded = request.files.get("csv_file")
    if uploaded is None or not uploaded.filename:
        return _render_users_page(error="Please choose a CSV file to upload.", status_code=400)

    gen_keys = request.form.get("generate_api_keys") == "on"
    try:
        result = process_bulk_user_csv(
            uploaded.read(),
            filename=uploaded.filename,
            generate_api_keys=gen_keys,
            actor_user=g.current_user,
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return _render_users_page(error=str(exc), status_code=400)

    # Store sanitized summary (never raw API keys) in session for report download.
    sanitized_success = [
        {k: v for k, v in item.items() if k != "raw_api_key"}
        for item in result["successful"]
    ]
    session["last_bulk_upload_report"] = {
        "successful": sanitized_success,
        "failed": result["failed"],
    }

    msg = f"Bulk upload complete: {result['created_count']} created, {result['failed_count']} failed."
    return _render_users_page(message=msg, bulk_result=result)


@admin_users_bp.get("/bulk-report")
@permission_required("users.manage")
def bulk_csv_report():
    """Download the CSV report for the most recent bulk upload."""
    report_data = session.get("last_bulk_upload_report")
    if not report_data:
        return redirect(url_for("admin_users.users_list", error="No recent bulk upload report available."))
    csv_text = build_upload_report_csv(report_data)
    return Response(
        csv_text,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=bulk_upload_report.csv"},
    )


# ---------------------------------------------------------------------------
# API v1 Endpoints Protected by SC_API_* Middleware
# ---------------------------------------------------------------------------


@api_v1_bp.get("/whoami")
@api_key_required()
def api_v1_whoami():
    """Verify an SC_API_* key and return the authenticated user & credential metadata."""
    return (
        jsonify(
            {
                "ok": True,
                "user": {
                    "user_id": g.current_user.get("user_id"),
                    "name": g.current_user.get("name"),
                    "email": g.current_user.get("email"),
                    "role": g.current_user.get("role"),
                },
                "credential": {
                    "credential_id": g.api_credential.get("credential_id"),
                    "label": g.api_credential.get("label"),
                    "key_prefix": g.api_credential.get("key_prefix"),
                },
            }
        ),
        200,
    )


@api_v1_bp.get("/users")
@api_key_required("users.manage")
def api_v1_list_users():
    """Return user directory for authorized API key holders."""
    users = list_users()
    payload = [
        {
            "user_id": u.get("user_id"),
            "name": u.get("name"),
            "email": u.get("email"),
            "role": u.get("role"),
            "is_active": u.get("is_active", False),
        }
        for u in users
    ]
    return jsonify({"ok": True, "users": payload}), 200
