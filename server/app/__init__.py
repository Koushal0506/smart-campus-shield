"""Flask application factory for Smart Campus Shield AI Central Server."""

from __future__ import annotations

import uuid
import click
from flask import Flask, g

from app.config import resolve_config
from app.errors import register_error_handlers
from app.extensions import csrf, limiter, socketio
from app.logging_config import configure_logging
from app.models.db import init_db
from app.models.indexes import ensure_indexes
from app.routes.health import health_bp


def create_app(config_name: str | None = None) -> Flask:
    """Create, configure, and return the Flask application instance."""
    app = Flask(__name__)
    config_cls = resolve_config(config_name)
    app.config.from_object(config_cls)

    configure_logging(app)

    # Initialize extensions (SocketIO, CSRF, and Limiter are wired now for later phases).
    csrf.init_app(app)
    limiter.init_app(app)
    socketio.init_app(app)

    init_db(app)

    @app.before_request
    def _assign_request_id() -> None:
        g.request_id = uuid.uuid4().hex[:12]

    app.register_blueprint(health_bp)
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
