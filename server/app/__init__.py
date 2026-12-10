"""Flask application factory for Smart Campus Shield AI Central Server."""

from __future__ import annotations

from datetime import timedelta
import getpass
import uuid
import click
from flask import Flask, g

from app.config import resolve_config
from app.errors import register_error_handlers
from app.extensions import csrf, limiter, socketio
from app.logging_config import configure_logging
from app.models.db import init_db
from app.models.indexes import ensure_indexes
from app.routes.admin_users import admin_users_bp
from app.routes.auth import auth_bp
from app.routes.health import health_bp
from app.security.validators import ValidationError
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
    # Note for Phase 6: /api/agent/* blueprints authenticate via X-Device-Id + X-Api-Key
    # headers (not browser cookies) and will be explicitly exempted with csrf.exempt(agent_bp).
    register_error_handlers(app)
    _register_cli_commands(app)

    return app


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
