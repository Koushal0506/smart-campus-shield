"""Frozen Contract v2 Agent API endpoints (/api/agent/*)."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from app.extensions import limiter
from app.security.agent_auth import agent_auth_required, agent_device_key_func
from app.security.validators import ValidationError
from app.services.agent_service import (
    fetch_and_deliver_commands,
    process_agent_event,
    process_heartbeat,
    record_command_result,
    store_activity_samples,
    validate_activity_samples,
    validate_heartbeat_payload,
)
from app.services.detection_service import enqueue_detection_batch
from app.services.student_service import enroll_device_with_credential

agent_bp = Blueprint("agent_api", __name__, url_prefix="/api/agent")


def _json_body():
    payload = request.get_json(silent=True)
    if payload is None:
        raise ValidationError("Request body must be valid JSON.")
    return payload


@agent_bp.post("/enroll")
@limiter.limit("10 per minute")
def enroll():
    """Exchange a time-limited SC_ENROLL_* token for permanent device credentials."""
    try:
        body = _json_body()
        device, raw_api_key, student = enroll_device_with_credential(
            enrollment_token=body.get("enrollment_token"),
            hostname=body.get("hostname"),
            os_platform=body.get("os_platform", ""),
            lab_code=body.get("lab_code", "GENERAL"),
            ip_address=request.remote_addr,
        )
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 401

    return (
        jsonify(
            {
                "ok": True,
                "device_id": device["device_id"],
                "api_key": raw_api_key,
                "user_id": student["user_id"],
                "lab_code": device["lab_code"],
            }
        ),
        201,
    )


@agent_bp.post("/heartbeat")
@agent_auth_required
@limiter.limit("30 per minute", key_func=agent_device_key_func)
def heartbeat():
    """Handle 10-second agent heartbeat and return active settings."""
    try:
        data = validate_heartbeat_payload(_json_body())
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    return jsonify(process_heartbeat(g.current_device, data)), 200


@agent_bp.post("/activity")
@agent_auth_required
@limiter.limit("30 per minute", key_func=agent_device_key_func)
def activity():
    """Validate and store up to 100 minimized activity samples."""
    try:
        cleaned = validate_activity_samples(_json_body(), g.current_device)
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    accepted = store_activity_samples(cleaned)
    # Run rule/AI detection asynchronously so ingest latency stays low and errors never block uploads.
    enqueue_detection_batch(cleaned)
    return jsonify({"ok": True, "accepted": accepted}), 200


@agent_bp.post("/event")
@agent_auth_required
@limiter.limit("30 per minute", key_func=agent_device_key_func)
def event():
    """Store agent lifecycle or tamper event."""
    try:
        process_agent_event(g.current_device, _json_body())
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    return jsonify({"ok": True}), 200


@agent_bp.get("/commands")
@agent_auth_required
@limiter.limit("60 per minute", key_func=agent_device_key_func)
def commands():
    """Return pending non-expired commands for this device and mark delivered."""
    pending = fetch_and_deliver_commands(g.current_device["device_id"])
    return jsonify({"ok": True, "commands": pending}), 200


@agent_bp.post("/commands/<command_id>/result")
@agent_auth_required
@limiter.limit("30 per minute", key_func=agent_device_key_func)
def command_result(command_id: str):
    """Record command execution result idempotently for this device."""
    try:
        found = record_command_result(
            g.current_device["device_id"],
            command_id,
            _json_body(),
        )
    except ValidationError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400

    if not found:
        return jsonify({"ok": False, "error": "Command not found for this device."}), 404
    return jsonify({"ok": True}), 200
