"""Constant-time device API key authentication decorator for /api/agent/*."""

from __future__ import annotations

from functools import wraps
from flask import current_app, g, has_app_context, jsonify, request

from app.models.device import find_device_by_id, verify_api_key_hash

_GENERIC_AUTH_ERROR = "Invalid or inactive device credentials."


def _log_agent_debug(msg: str, *args) -> None:
    if has_app_context():
        current_app.logger.info(msg, *args)


def agent_device_key_func() -> str:
    """Rate-limit key function scoped per X-Device-Id header (falling back to IP)."""
    dev_id = request.headers.get("X-Device-Id")
    if isinstance(dev_id, str) and dev_id.strip():
        return f"device:{dev_id.strip()[:64]}"
    return request.remote_addr or "unknown"


def agent_auth_required(view_func):
    """Authenticate /api/agent/* requests via X-Device-Id and X-Api-Key headers."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        device_id = request.headers.get("X-Device-Id")
        api_key = request.headers.get("X-Api-Key")

        if (
            not isinstance(device_id, str)
            or not isinstance(api_key, str)
            or not device_id.strip()
            or not api_key.strip()
        ):
            return jsonify({"ok": False, "error": _GENERIC_AUTH_ERROR}), 401

        device = find_device_by_id(device_id.strip())
        if (
            device is None
            or device.get("is_deleted", False)
            or device.get("status") != "active"
        ):
            _log_agent_debug(
                "agent_auth rejected: device_id=%s found=%s status=%s",
                device_id.strip(),
                device is not None,
                device.get("status") if device else "missing",
            )
            return jsonify({"ok": False, "error": _GENERIC_AUTH_ERROR}), 401

        if not verify_api_key_hash(api_key.strip(), str(device.get("api_key_hash", ""))):
            _log_agent_debug("agent_auth rejected: device_id=%s hash_mismatch", device_id.strip())
            return jsonify({"ok": False, "error": _GENERIC_AUTH_ERROR}), 401

        _log_agent_debug("agent_auth accepted: device_id=%s path=%s", device["device_id"], request.path)
        g.current_device = device
        return view_func(*args, **kwargs)

    return wrapped
