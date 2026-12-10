"""Role-based dashboard routes and JSON endpoints."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, redirect, render_template, url_for

from app.extensions import limiter
from app.security.decorators import login_required_custom, permission_required, roles_required
from app.services.dashboard_service import get_admin_charts, get_admin_summary, get_faculty_dashboard_data
from app.services.email_service import is_smtp_configured

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/")
def root_index():
    """Redirect root requests to the dashboard (or login if unauthenticated)."""
    return redirect(url_for("dashboard.index"))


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
    return render_template("error.html", status_code=403, message="Unsupported role."), 403


@dashboard_bp.get("/admin/dashboard")
@roles_required("super_admin", "college_admin")
def admin_dashboard():
    """Render the SOC admin dashboard with real MongoDB summary counts."""
    summary = get_admin_summary()
    return render_template(
        "dashboards/admin.html",
        summary=summary,
        smtp_configured=is_smtp_configured(),
    )


@dashboard_bp.get("/faculty/dashboard")
@roles_required("faculty")
def faculty_dashboard():
    """Render the faculty dashboard with real classes, lab computers, incidents, and activity."""
    data = get_faculty_dashboard_data(g.current_user)
    return render_template("dashboards/faculty.html", data=data)


@dashboard_bp.get("/lab/dashboard")
@roles_required("lab_admin")
def lab_dashboard():
    """Render the lab administrator dashboard shell with honest empty states."""
    return render_template("dashboards/lab_admin.html", assigned_labs=g.current_user.get("assigned_labs", []))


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
