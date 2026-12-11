"""Role-based dashboard routes and JSON endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from flask import Blueprint, current_app, g, jsonify, redirect, render_template, request, url_for

from app.ai.orchestrator import get_ai_orchestrator
from app.extensions import limiter
from app.models.db import get_db, ping_db
from app.security.decorators import login_required_custom, permission_required, roles_required
from app.services.audit_service import log_event
from app.services.assistant_service import query_admin_assistant
from app.services.dashboard_service import (
    get_admin_charts,
    get_admin_summary,
    get_ai_agent_telemetry,
    get_ai_insights,
    get_faculty_dashboard_data,
    get_lab_admin_dashboard_data,
    get_live_feed_data,
)
from app.services.email_service import is_smtp_configured
from app.services.release_service import RELEASES_ROOT, get_platform_releases_overview

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/dashboard")
@login_required_custom
def index():
    """Redirect authenticated users to their role-specific dashboard."""
    role = g.current_user.get("role")
    if role in {"super_admin", "college_admin"}:
        return redirect(url_for("dashboard.admin_dashboard"))
    if role == "faculty":
        return redirect(url_for("dashboard.faculty_dashboard"))
    if role == "lab_admin":
        return redirect(url_for("dashboard.lab_dashboard"))
    if role == "user":
        return redirect(url_for("dashboard.user_dashboard"))
    return render_template("error.html", status_code=403, message="Unsupported role."), 403


@dashboard_bp.get("/admin/dashboard")
@roles_required("super_admin", "college_admin")
def admin_dashboard():
    """Render the SOC admin dashboard with real MongoDB summary counts."""
    summary = get_admin_summary()
    ai_insights = get_ai_insights(g.current_user)
    ai_telemetry = get_ai_agent_telemetry()
    return render_template(
        "dashboards/admin.html",
        summary=summary,
        ai_insights=ai_insights,
        ai_telemetry=ai_telemetry,
        smtp_configured=is_smtp_configured(),
    )


@dashboard_bp.get("/faculty/dashboard")
@roles_required("faculty")
def faculty_dashboard():
    """Render the faculty dashboard with real classes, lab computers, incidents, and activity."""
    data = get_faculty_dashboard_data(g.current_user)
    ai_insights = get_ai_insights(g.current_user)
    return render_template("dashboards/faculty.html", data=data, ai_insights=ai_insights)


@dashboard_bp.get("/lab/dashboard")
@roles_required("lab_admin")
def lab_dashboard():
    """Render the lab administrator dashboard with real lab computers, incidents, and activity."""
    data = get_lab_admin_dashboard_data(g.current_user)
    return render_template("dashboards/lab_admin.html", data=data)


@dashboard_bp.get("/user/dashboard")
@roles_required("user")
def user_dashboard():
    """Render the standard user account summary page."""
    return render_template("dashboards/user.html")


@dashboard_bp.get("/api/dashboard/live")
@login_required_custom
@limiter.limit("60 per minute")
def api_dashboard_live():
    """Polling fallback returning live summary counts and latest scoped incidents."""
    return jsonify({"ok": True, "data": get_live_feed_data(g.current_user)}), 200


@dashboard_bp.get("/audit-logs")
@permission_required("audit.view")
def audit_logs_index():
    """Display immutable security and administrative audit logs with action filter."""
    action_filter = request.args.get("action", "").strip()
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    per_page = 25
    query = {"action": action_filter} if action_filter else {}
    col = get_db()["audit_logs"]
    total = col.count_documents(query)
    logs = list(col.find(query).sort("created_at", -1).skip((page - 1) * per_page).limit(per_page))
    return render_template(
        "audit_logs.html",
        logs=logs,
        total=total,
        page=page,
        total_pages=max(1, (total + per_page - 1) // per_page),
        action_filter=action_filter,
    )


@dashboard_bp.get("/api/dashboard/summary")
@permission_required("incidents.view_all")
@limiter.limit("60 per minute")
def api_dashboard_summary():
    """Return real summary counts for admin dashboards."""
    return jsonify({"ok": True, "data": get_admin_summary()}), 200


@dashboard_bp.get("/api/dashboard/charts")
@permission_required("incidents.view_all")
@limiter.limit("60 per minute")
def api_dashboard_charts():
    """Return real Chart.js datasets for admin dashboards."""
    return jsonify({"ok": True, "data": get_admin_charts()}), 200


@dashboard_bp.get("/api/dashboard/ai-insights")
@login_required_custom
@limiter.limit("60 per minute")
def api_dashboard_ai_insights():
    """Return role-scoped AI insights with explicit authorization checks."""
    try:
        insights = get_ai_insights(g.current_user)
        return jsonify({"ok": True, "data": insights}), 200
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403


@dashboard_bp.post("/api/admin/assistant")
@permission_required("incidents.view_all")
@limiter.limit("30 per minute")
def api_admin_assistant():
    """Authorized Administrator AI Assistant endpoint using real MongoDB aggregates."""
    payload = request.get_json(silent=True) or {}
    question = str(payload.get("question") or "").strip()
    try:
        result = query_admin_assistant(question, g.current_user)
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    log_event(
        actor_id=g.current_user.get("_id"),
        action="admin_assistant_query",
        target="ai_assistant",
        ip=request.remote_addr,
        outcome="success",
        details={"provider": result["provider"], "question_length": len(question)},
    )
    return jsonify(result), 200


@dashboard_bp.route("/demo-info", methods=["GET"])
@login_required_custom
def demo_info():
    """Explain the DEMO DATA PRESENT banner and how to clear demo data via CLI."""
    from app.services.demo_service import get_demo_status

    return render_template("dashboard/demo_info.html", demo_status=get_demo_status())


@dashboard_bp.get("/admin/system-health")
@roles_required("super_admin", "college_admin")
def admin_system_health():
    """Render live System Health status across all backend, AI, SMTP, storage, and agent components."""
    now = datetime.now(timezone.utc)
    db_up = ping_db()
    db = get_db() if db_up else None

    orch = get_ai_orchestrator()
    ai_avail = orch.get_provider_availability()
    any_ext_ai = ai_avail["gemini"]["available"] or ai_avail["groq"]["available"]

    smtp_ok = is_smtp_configured()
    last_email_err = None
    if db is not None:
        err_doc = db["email_logs"].find_one({"status": "failed"}, sort=[("updated_at", -1)])
        if err_doc:
            last_email_err = err_doc.get("error_summary")

    releases = {p["platform"]: p for p in get_platform_releases_overview()}
    upload_dir = Path(current_app.config.get("UPLOAD_FOLDER", ""))
    storage_ok = upload_dir.exists() and os.access(upload_dir, os.W_OK) and RELEASES_ROOT.exists()

    missing_env = []
    for k in ("SECRET_KEY", "MONGO_URI", "API_KEY_PEPPER", "GEMINI_API_KEY", "GROQ_API_KEY", "SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM"):
        if not (current_app.config.get(k) or os.environ.get(k)):
            missing_env.append(k)

    components = [
        {"name": "Flask Backend", "status": "Connected", "ok": True, "detail": "Application factory active"},
        {"name": "MongoDB", "status": "Connected" if db_up else "Disconnected", "ok": db_up, "detail": f"DB: {current_app.config.get('MONGO_DB_NAME')}"},
        {"name": "AI Provider (Local + LLM)", "status": "Available" if ai_avail["local_ml"]["available"] else "Unavailable", "ok": ai_avail["local_ml"]["available"], "detail": f"Local ML active; External LLM: {'Gemini/Groq ready' if any_ext_ai else 'Not configured'}"},
        {"name": "SMTP Email", "status": "Configured" if smtp_ok else "Unavailable", "ok": smtp_ok, "detail": last_email_err or ("Ready for delivery" if smtp_ok else "Missing SMTP_* env vars")},
        {"name": "Windows Agent", "status": f"Built ({releases['windows']['release']['version']})" if releases.get("windows", {}).get("available") else "Not Built", "ok": bool(releases.get("windows", {}).get("available")), "detail": releases.get("windows", {}).get("notes", "")},
        {"name": "Linux Agent (.deb)", "status": f"Built ({releases['linux']['release']['version']})" if releases.get("linux", {}).get("available") else "Not Built", "ok": bool(releases.get("linux", {}).get("available")), "detail": releases.get("linux", {}).get("notes", "")},
        {"name": "macOS Agent", "status": "Not Built (macOS Host Required)", "ok": False, "detail": releases.get("macos", {}).get("notes", "")},
        {"name": "Public Portal", "status": "Available", "ok": True, "detail": "Routes /, /register, /privacy, /terms active"},
        {"name": "Device Registration", "status": "Working" if db_up else "Degraded", "ok": db_up, "detail": "POST /api/agent/enroll active"},
        {"name": "Notification System", "status": "Working" if smtp_ok else "Degraded (Local Log Only)", "ok": smtp_ok, "detail": "email_logs queue & retry active"},
        {"name": "File Storage", "status": "Available" if storage_ok else "Unavailable", "ok": storage_ok, "detail": f"Uploads writable: {upload_dir.exists()}"},
    ]

    return render_template(
        "admin_system_health.html",
        components=components,
        ai_avail=ai_avail,
        missing_env=missing_env,
        checked_at=now,
    )
