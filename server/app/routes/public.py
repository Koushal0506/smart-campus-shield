"""Public website routes: project description landing page and legal notices."""

from __future__ import annotations

from flask import Blueprint, render_template

public_bp = Blueprint("public", __name__)


@public_bp.get("/")
def landing():
    """Public project description landing page accessible without authentication."""
    return render_template("public/index.html")


@public_bp.get("/privacy")
def privacy_policy():
    """Public privacy notice explaining telemetry scope and data protection."""
    return render_template("public/privacy.html")


@public_bp.get("/terms")
def terms_of_use():
    """Public terms of use for authorized campus computer monitoring."""
    return render_template("public/terms.html")
