"""Public website routes: project description landing page, verified agent downloads, and legal notices."""

from __future__ import annotations

from flask import Blueprint, abort, current_app, g, render_template, request, send_file

from app.extensions import limiter
from app.services.release_service import (
    get_platform_releases_overview,
    record_download,
    resolve_release_file,
    sync_local_releases,
)

public_bp = Blueprint("public", __name__)


@public_bp.get("/")
def landing():
    """Public project description landing page accessible without authentication."""
    try:
        sync_local_releases()
        platforms = get_platform_releases_overview()
    except Exception:
        platforms = []
    ext_win_url = str(current_app.config.get("WINDOWS_AGENT_DOWNLOAD_URL") or "").strip()
    if not ext_win_url:
        import os
        ext_win_url = str(os.environ.get("WINDOWS_AGENT_DOWNLOAD_URL") or "").strip()
    return render_template("public/index.html", platforms=platforms, external_windows_url=ext_win_url)


@public_bp.get("/download/<release_id>")
@limiter.limit("30 per minute")
def download_release(release_id: str):
    """Serve a verified agent installer/package from RELEASES_ROOT."""
    resolved = resolve_release_file(release_id)
    if resolved is None:
        abort(404)
    rel, full_path = resolved
    uid = (g.current_user or {}).get("user_id") if getattr(g, "current_user", None) else None
    record_download(
        release=rel,
        user_id=uid,
        ip_address=request.remote_addr,
        user_agent=request.headers.get("User-Agent", ""),
    )
    return send_file(
        full_path,
        as_attachment=True,
        download_name=rel["filename"],
    )


@public_bp.get("/privacy")
def privacy_policy():
    """Public privacy notice explaining telemetry scope and data protection."""
    return render_template("public/privacy.html")


@public_bp.get("/terms")
def terms_of_use():
    """Public terms of use for authorized campus computer monitoring."""
    return render_template("public/terms.html")
