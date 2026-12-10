"""Centralized HTTP and unhandled exception handlers."""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

_STATUS_MESSAGES: dict[int, str] = {
    400: "Bad request.",
    401: "Authentication required.",
    403: "You do not have permission to access this resource.",
    404: "The requested resource was not found.",
    405: "HTTP method not allowed for this endpoint.",
    429: "Too many requests. Please slow down and try again.",
    500: "An internal server error occurred.",
}


def _is_api_request() -> bool:
    """Determine whether the current request targets an /api/ endpoint."""
    return request.path.startswith("/api/")


def _render_error(status_code: int, message: str):
    """Return Contract-compliant JSON for /api/ routes and HTML for web routes."""
    if _is_api_request():
        return jsonify({"ok": False, "error": message}), status_code
    return render_template("error.html", status_code=status_code, message=message), status_code


def register_error_handlers(app: Flask) -> None:
    """Attach JSON/HTML error handlers for standard HTTP errors and exceptions."""
    for code, default_msg in _STATUS_MESSAGES.items():
        def _make_handler(status_code: int, msg: str):
            def _handler(error: Exception):
                # Use safe generic messages; never expose raw tracebacks or internal details.
                if isinstance(error, HTTPException) and status_code == 429:
                    return _render_error(status_code, msg)
                return _render_error(status_code, msg)
            return _handler

        app.register_error_handler(code, _make_handler(code, default_msg))

    @app.errorhandler(Exception)
    def _handle_unexpected_exception(error: Exception):
        if isinstance(error, HTTPException):
            code = error.code or 500
            msg = _STATUS_MESSAGES.get(code, "Request could not be processed.")
            return _render_error(code, msg)

        app.logger.exception("Unhandled server exception on path=%s", request.path)
        return _render_error(500, _STATUS_MESSAGES[500])
