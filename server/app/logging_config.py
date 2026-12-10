"""Structured logging configuration with secret redaction and rotating files."""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path
from flask import Flask, g, has_request_context

_SENSITIVE_PATTERNS = [
    re.compile(r"(?i)(x-api-key|authorization|password|secret_key|smtp_password)\s*[:=]\s*\S+"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
]


class RequestContextFilter(logging.Filter):
    """Attach request_id to log records and redact accidental secret patterns."""

    def filter(self, record: logging.LogRecord) -> bool:
        if has_request_context():
            record.request_id = getattr(g, "request_id", "-")
        else:
            record.request_id = "-"

        # Redact sensitive key-value patterns if any module formats headers/config into logs.
        message = record.getMessage()
        sanitized = message
        for pattern in _SENSITIVE_PATTERNS:
            sanitized = pattern.sub(r"\1=[REDACTED]", sanitized)
        if sanitized != message:
            record.msg = sanitized
            record.args = ()
        return True


def configure_logging(app: Flask) -> None:
    """Configure console and rotating-file structured logging for the Flask app."""
    log_level_name = str(app.config.get("LOG_LEVEL", "INFO")).upper()
    log_level = getattr(logging, log_level_name, logging.INFO)

    log_dir = Path(app.config.get("LOG_DIR", "logs"))
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "server.log"

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | req=%(request_id)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )

    context_filter = RequestContextFilter()

    console_handler = logging.StreamHandler()
    console_handler.setLevel(log_level)
    console_handler.setFormatter(formatter)
    console_handler.addFilter(context_filter)

    file_handler = RotatingFileHandler(
        log_file,
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(log_level)
    file_handler.setFormatter(formatter)
    file_handler.addFilter(context_filter)

    # Replace existing handlers on app.logger so repeated create_app() calls do not duplicate lines.
    app.logger.handlers.clear()
    app.logger.addHandler(console_handler)
    app.logger.addHandler(file_handler)
    app.logger.setLevel(log_level)
    app.logger.propagate = False
