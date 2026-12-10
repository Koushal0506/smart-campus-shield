"""Flask application factory for Smart Campus Shield AI Central Server."""

from __future__ import annotations

from datetime import timedelta
import getpass
import uuid
import click
from flask import Flask, g

from app.ai.classifier import train_classifier
from app.config import resolve_config
from app.errors import register_error_handlers
from app.extensions import csrf, limiter, socketio
from app.logging_config import configure_logging
from app.models.db import get_db, init_db
from app.models.indexes import ensure_indexes
from app.routes.admin_users import admin_users_bp
from app.routes.agent_api import agent_bp
from app.routes.auth import auth_bp
from app.routes.commands import commands_bp
from app.routes.dashboard import dashboard_bp
from app.routes.detection import detection_bp
from app.routes.devices import devices_bp
from app.routes.health import health_bp
from app.routes.incidents import incidents_bp
from app.routes.notifications import notifications_bp
from app.routes.ocr import ocr_bp
from app.routes.reports import reports_bp
from app.routes.timetables import timetables_bp
from app.security.permissions import role_has_permission
from app.security.validators import ValidationError
from app.services.detection_service import seed_restricted_rules
from app.services.email_service import recover_pending_email_jobs
from app.services.retention_service import cleanup_orphaned_uploads
from app.services.user_service import create_user, has_super_admin


def create_app(config_name: str | None = None) -> Flask:
    """Create, configure, and return the Flask application instance."""
    app = Flask(__name__)
    config_cls = resolve_config(config_name)
    app.config.from_object(config_cls)

    configure_logging(app)

    # Enforce 30-minute idle/session lifetime at cookie level alongside server-side tracking.
    app.permanent_session_lifetime = timedelta(
        minutes=int(app.config.get("PERMANENT_SESSION_LIFETIME_MINUTES", 30))
    )

    # Initialize extensions (SocketIO, CSRF, and Limiter are wired now for later phases).
    csrf.init_app(app)
    limiter.init_app(app)
    socketio.init_app(app)

    init_db(app)

    @app.before_request
    def _assign_request_id() -> None:
        g.request_id = uuid.uuid4().hex[:12]

    app.register_blueprint(health_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_users_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(devices_bp)
    app.register_blueprint(detection_bp)
    app.register_blueprint(timetables_bp)
    app.register_blueprint(ocr_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(notifications_bp)
    app.register_blueprint(commands_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(agent_bp)

    @app.after_request
    def _apply_security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; frame-ancestors 'self'; object-src 'none'; base-uri 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if not app.debug and not app.testing and app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response
    # Register SocketIO event handlers without shadowing local `app`.
    __import__("app.routes.realtime")
    if not app.config.get("TESTING", False):
        try:
            recover_pending_email_jobs()
        except Exception:
            pass
    # /api/agent/* endpoints authenticate via X-Device-Id + X-Api-Key headers (not cookies).
    csrf.exempt(agent_bp)
    _register_context_processors(app)
    register_error_handlers(app)
    _register_cli_commands(app)

    return app


def _register_context_processors(app: Flask) -> None:
    """Inject role-aware navigation items and app version into all Jinja templates."""

    @app.context_processor
    def _inject_ui_context() -> dict[str, object]:
        user = getattr(g, "current_user", None)
        role = user.get("role") if isinstance(user, dict) else None

        nav_items: list[dict[str, object]] = []
        if role:
            nav_items.append({"label": "Dashboard", "url": "/dashboard", "enabled": True})
            if role_has_permission(role, "devices.view"):
                nav_items.append({"label": "Devices & Labs", "url": "/devices", "enabled": True})
            if role_has_permission(role, "commands.warn"):
                nav_items.append({"label": "Commands", "url": "/commands", "enabled": True})
            if role_has_permission(role, "incidents.view_all") or role_has_permission(role, "incidents.view_assigned"):
                nav_items.append({"label": "Incidents", "url": "/incidents", "enabled": True})
            if role_has_permission(role, "timetable.manage"):
                nav_items.append({"label": "Timetables", "url": "/timetables", "enabled": True})
            if role_has_permission(role, "reports.view"):
                nav_items.append({"label": "Reports", "url": "/reports", "enabled": True})
            if role_has_permission(role, "users.manage"):
                nav_items.append({"label": "User Management", "url": "/admin/users", "enabled": True})
            if role_has_permission(role, "audit.view"):
                nav_items.append({"label": "Notifications", "url": "/notifications", "enabled": True})
                nav_items.append({"label": "Audit Logs", "url": "/audit-logs", "enabled": True})
            if role_has_permission(role, "devices.manage"):
                nav_items.append({"label": "Detection Rules", "url": "/detection/rules", "enabled": True})
            if role_has_permission(role, "settings.manage"):
                nav_items.append({"label": "AI & Training", "url": "/detection/ai", "enabled": True})
            if role_has_permission(role, "settings.manage"):
                nav_items.append({"label": "Settings", "url": "/admin/settings", "enabled": True})
            nav_items.append({"label": "Change Password", "url": "/change-password", "enabled": True})

        return {
            "nav_items": nav_items,
            "app_version": "0.4.0-phase4",
        }


def _register_cli_commands(app: Flask) -> None:
    """Register administrative Flask CLI commands."""

    @app.cli.command("ensure-indexes")
    def ensure_indexes_command() -> None:
        """Create MongoDB indexes idempotently."""
        created = ensure_indexes()
        click.echo(f"Ensured {len(created)} MongoDB indexes: {', '.join(created)}")

    @app.cli.command("create-super-admin")
    def create_super_admin_command() -> None:
        """Interactively bootstrap the first Super Admin account (refuses if one exists)."""
        if has_super_admin():
            raise click.ClickException("A super_admin account already exists. Aborting.")

        email = click.prompt("Super Admin email").strip()
        name = click.prompt("Full name").strip()
        password = getpass.getpass("Password (min 12 chars, upper/lower/digit/symbol): ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            raise click.ClickException("Passwords do not match.")

        try:
            user = create_user(
                email=email,
                name=name,
                role="super_admin",
                password=password,
                must_change_password=False,
            )
        except ValidationError as exc:
            raise click.ClickException(str(exc)) from exc

        click.echo(f"Created super_admin account for {user['email']}.")

    @app.cli.command("seed-rules")
    def seed_rules_command() -> None:
        """Load curated restricted domains and apps into MongoDB idempotently."""
        counts = seed_restricted_rules()
        click.echo(f"Seeded {counts['domains']} domains and {counts['apps']} apps.")

    @app.cli.command("train-model")
    def train_model_command() -> None:
        """Train TF-IDF + LogisticRegression classifier and write docs/MODEL_REPORT.md."""
        metrics = train_classifier(db=get_db())
        click.echo(
            f"Trained {metrics['version']}: accuracy={metrics['accuracy']:.4f}, "
            f"macro_f1={metrics['macro_f1']:.4f} (report written to docs/MODEL_REPORT.md)."
        )

    @app.cli.command("cleanup-retention")
    def cleanup_retention_command() -> None:
        """Remove orphaned upload files older than 90 days."""
        removed = cleanup_orphaned_uploads(app.config["UPLOAD_FOLDER"])
        click.echo(f"Cleaned up {removed} orphaned upload file(s).")
