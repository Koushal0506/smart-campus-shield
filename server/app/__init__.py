"""Flask application factory for Smart Campus Shield AI Central Server."""

from __future__ import annotations

from datetime import timedelta
import getpass
import uuid
import click
from flask import Flask, g, request
from werkzeug.middleware.proxy_fix import ProxyFix

from app.ai.classifier import train_classifier
from app.ai.model_lifecycle import load_active_model
from app.config import resolve_config
from app.errors import register_error_handlers
from app.extensions import csrf, limiter, socketio
from app.logging_config import configure_logging
from app.models.db import get_db, init_db
from app.models.indexes import ensure_indexes
from app.routes.admin_students import admin_students_bp
from app.routes.admin_users import admin_users_bp, api_v1_bp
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
from app.routes.public import public_bp
from app.routes.reports import reports_bp
from app.routes.timetables import timetables_bp
from app.security.permissions import role_has_permission
from app.security.validators import ValidationError
from app.services.demo_service import (
    DemoSafetyError,
    clean_production_database,
    clear_demo_data,
    get_demo_status,
    has_demo_data,
    preview_production_cleanup,
    seed_demo_data,
)
from app.services.detection_service import seed_restricted_rules
from app.services.email_service import recover_pending_email_jobs
from app.services.retention_service import cleanup_orphaned_uploads
from app.services.user_service import create_user, has_super_admin, initialize_initial_users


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
    if not app.debug and not app.testing:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)
    raw_origins = str(app.config.get("CORS_ALLOWED_ORIGINS") or "").strip()
    allowed_origins = [o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()]
    csrf.init_app(app)
    limiter.init_app(app)
    socketio.init_app(app, cors_allowed_origins=allowed_origins or None)

    init_db(app)

    @app.before_request
    def _assign_request_id() -> None:
        g.request_id = uuid.uuid4().hex[:12]

    app.register_blueprint(public_bp)
    app.register_blueprint(health_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_students_bp)
    app.register_blueprint(admin_users_bp)
    app.register_blueprint(api_v1_bp)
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
        origin = request.headers.get("Origin", "").rstrip("/")
        if origin and origin in allowed_origins and request.path.startswith("/api/"):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Device-ID, X-API-Key"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        return response
    # Register SocketIO event handlers without shadowing local `app`.
    __import__("app.routes.realtime")
    if not app.config.get("TESTING", False):
        try:
            load_active_model()
            recover_pending_email_jobs()
        except Exception:
            pass
    # /api/agent/* and /api/v1/* authenticate via API key headers (not cookies).
    csrf.exempt(agent_bp)
    csrf.exempt(api_v1_bp)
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
                nav_items.append({"label": "Downloads & Installation", "url": "/downloads-center", "enabled": True})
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
                nav_items.append({"label": "Student Registrations", "url": "/admin/students", "enabled": True})
            if role_has_permission(role, "audit.view"):
                nav_items.append({"label": "Notifications", "url": "/notifications", "enabled": True})
                nav_items.append({"label": "Audit Logs", "url": "/audit-logs", "enabled": True})
                nav_items.append({"label": "System Health", "url": "/admin/system-health", "enabled": True})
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
            "demo_data_present": has_demo_data() if role else False,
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

    @app.cli.command("seed-demo")
    @click.option("--reset", is_flag=True, help="Clear existing demo data before seeding.")
    @click.option("--password-prompt", is_flag=True, help="Prompt once via getpass for a shared demo password.")
    @click.option("--faculty-email", default=None, help="Map one demo faculty account to your email for SMTP testing.")
    @click.option("--seed", type=int, default=None, help="Optional RNG seed for reproducible demo data.")
    @click.option(
        "--i-understand-this-is-not-production",
        "allow_non_standard_db",
        is_flag=True,
        help="Allow running against a database name not ending in _dev, _demo, or _test.",
    )
    def seed_demo_command(
        reset: bool,
        password_prompt: bool,
        faculty_email: str | None,
        seed: int | None,
        allow_non_standard_db: bool,
    ) -> None:
        """Populate a dev/demo database with clearly labelled demo users and data."""
        shared_pw: str | None = None
        if password_prompt:
            shared_pw = getpass.getpass("Shared demo password (min 12 chars, upper/lower/digit/symbol): ")
            confirm = getpass.getpass("Confirm shared demo password: ")
            if shared_pw != confirm:
                raise click.ClickException("Passwords do not match.")

        try:
            result = seed_demo_data(
                reset=reset,
                shared_password=shared_pw,
                faculty_email_override=faculty_email,
                seed=seed,
                allow_non_standard_db=allow_non_standard_db,
            )
        except (DemoSafetyError, ValidationError) as exc:
            raise click.ClickException(str(exc)) from exc

        for w in result["warnings"]:
            click.echo(f"WARNING: {w}")
        click.echo(f"Seeded demo batch {result['batch_id']} in database '{result['db_name']}'.")
        click.echo("=== DEMO USERS (printed once) ===")
        for u in result["users"]:
            click.echo(f"  [{u['role']}] {u['email']} | password={u['password']}")
        click.echo("=== FIRST 3 DEMO DEVICES (for tools/agent_simulator.py) ===")
        for d in result["printable_devices"]:
            click.echo(f"  {d['hostname']} | device_id={d['device_id']} | api_key={d['api_key']}")
        click.echo("=== SCENARIO VERIFICATION ===")
        for sc in result["scenarios"]:
            click.echo(f"  {sc['scenario']}: expected={sc['expected']}, actual={sc['actual']}")
        click.echo(f"Credentials saved to: {result['credentials_file']}")
        click.echo("IMPORTANT: Delete server/demo_credentials.txt after your demo and run `flask clear-demo` when done.")

    @app.cli.command("clear-demo")
    @click.option("--batch", "batch_id", default=None, help="Delete only a specific demo_batch_id.")
    @click.option(
        "--i-understand-this-is-not-production",
        "allow_non_standard_db",
        is_flag=True,
        help="Allow running against a database name not ending in _dev, _demo, or _test.",
    )
    def clear_demo_command(batch_id: str | None, allow_non_standard_db: bool) -> None:
        """Delete all documents marked is_demo=True without touching real data."""
        try:
            res = clear_demo_data(batch_id=batch_id, allow_non_standard_db=allow_non_standard_db)
        except DemoSafetyError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"Deleted {res['total_deleted']} demo document(s): {res['counts']}")

    @app.cli.command("demo-status")
    def demo_status_command() -> None:
        """Print counts of is_demo=True documents per collection."""
        st = get_demo_status()
        click.echo(f"Demo data present: {st['present']} (total={st['total']})")
        for col, cnt in st["counts"].items():
            click.echo(f"  {col}: {cnt}")

    @app.cli.command("clean-production-db")
    @click.option("--confirm", default=None, help="Database name confirmation for non-interactive runs.")
    def clean_production_db_command(confirm: str | None) -> None:
        """Safely remove demo records from the configured database after explicit confirmation."""
        preview = preview_production_cleanup()
        db_name = preview["db_name"]
        click.echo(f"Target DB: {db_name} | demo={preview['total_demo']} | orphaned={preview['total_orphaned']}")
        if preview["total_demo"] == 0 and preview["total_orphaned"] == 0 and not preview["credentials_file_exists"]:
            click.echo("Database is already clean.")
            return
        confirm_val = confirm if confirm is not None else click.prompt(f"Type '{db_name}' to confirm")
        try:
            res = clean_production_database(confirm_db_name=confirm_val)
        except DemoSafetyError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"Deleted {res['total_deleted']} demo document(s): {res['counts']}")

    @app.cli.command("init-users")
    def init_users_command() -> None:
        """Idempotently initialize the six SCU-0001..SCU-0006 user accounts."""
        ensure_indexes()
        res = initialize_initial_users()
        for u in res["preserved"]:
            click.echo(f"Preserved: {u['user_id']} | {u['name']} | {u['email']} ({u['role']})")
        for u in res["created"]:
            click.echo(
                f"Created:   {u['user_id']} | {u['name']} | {u['email']} ({u['role']}) | "
                f"one_time_password={u['one_time_password']}"
            )
        click.echo(f"Next User ID: {res['next_user_id']}")

    @app.cli.command("sync-releases")
    def sync_releases_command() -> None:
        """Scan server/releases/ and register verified installers in MongoDB."""
        from app.services.release_service import sync_local_releases

        ensure_indexes()
        synced = sync_local_releases()
        click.echo(f"Synced {len(synced)} active software release(s).")
