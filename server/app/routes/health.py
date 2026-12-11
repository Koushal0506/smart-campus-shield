"""Health-check endpoint for server and MongoDB liveness monitoring."""

from __future__ import annotations

from datetime import datetime, timezone
from flask import Blueprint, jsonify

from app.extensions import limiter
from app.models.db import ping_db

health_bp = Blueprint("health", __name__)


@health_bp.get("/api/health")
@health_bp.get("/health")
@limiter.limit("60 per minute")
def health_check():
    """Return application and database liveness status without exposing secrets."""
    db_up = ping_db()
    return jsonify(
        {
            "ok": True,
            "status": {
                "app": "up",
                "database": "up" if db_up else "down",
            },
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    ), 200
