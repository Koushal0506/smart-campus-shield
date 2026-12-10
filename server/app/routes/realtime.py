"""Authenticated and role-authorized Flask-SocketIO real-time notification handlers."""

from __future__ import annotations

import logging
from typing import Any
from flask import session
from flask_socketio import emit, join_room

from app.extensions import socketio
from app.services.audit_service import log_event
from app.services.user_service import get_user_by_id

_LOGGER = logging.getLogger(__name__)


def _get_socket_user() -> dict[str, Any] | None:
    """Authenticate SocketIO connection from the signed Flask session."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = get_user_by_id(str(user_id))
    if not user or not user.get("is_active", False):
        return None
    return user


def can_join_room(user: dict[str, Any], room_name: str) -> bool:
    """Authorize room joining on the server per user role and lab assignment."""
    if not isinstance(room_name, str) or not room_name.strip():
        return False
    room = room_name.strip()
    role = user.get("role")
    uid = str(user.get("_id"))
    assigned_labs = user.get("assigned_labs") or []

    if room == "admins":
        return role in {"super_admin", "college_admin"}

    if room.startswith("user:"):
        target_uid = room[len("user:") :]
        return target_uid == uid

    if room.startswith("lab:"):
        lab_code = room[len("lab:") :]
        if role in {"super_admin", "college_admin"}:
            return True
        if role in {"lab_admin", "faculty"}:
            return not assigned_labs or lab_code in assigned_labs
        return False

    return False


@socketio.on("connect")
def handle_connect():
    """Reject unauthenticated SocketIO connections."""
    user = _get_socket_user()
    if user is None:
        return False
    # Auto-join the user's personal room and admin room if authorized.
    join_room(f"user:{user['_id']}")
    if user.get("role") in {"super_admin", "college_admin"}:
        join_room("admins")
    return True


@socketio.on("subscribe")
def handle_subscribe(data):
    """Authorize and join a requested room (admins, lab:<code >, user:<id>)."""
    user = _get_socket_user()
    if user is None:
        emit("error", {"ok": False, "error": "Authentication required."})
        return

    room_name = data.get("room") if isinstance(data, dict) else None
    if not can_join_room(user, room_name or ""):
        log_event(
            actor_id=user.get("_id"),
            action="socket_room_denied",
            target=str(room_name or ""),
            ip=None,
            outcome="denied",
        )
        emit("error", {"ok": False, "error": "Not authorized to join this room."})
        return

    join_room(room_name.strip())
    emit("subscribed", {"ok": True, "room": room_name.strip()})


def emit_incident_notification(incident: dict[str, Any]) -> None:
    """Emit a real-time incident notification to authorized admin, lab, and user rooms."""
    payload = {
        "incident_id": str(incident.get("_id")),
        "device_id": incident.get("device_id"),
        "lab_code": incident.get("lab_code", ""),
        "category": incident.get("category"),
        "severity": incident.get("severity"),
        "risk_score": incident.get("risk_score"),
        "assignment_source": incident.get("assignment_source"),
        "assigned_to_name": incident.get("assigned_to_name", ""),
        "status": incident.get("status"),
    }
    try:
        socketio.emit("new_incident", payload, to="admins")
        lab_code = incident.get("lab_code")
        if lab_code:
            socketio.emit("new_incident", payload, to=f"lab:{lab_code}")
        assigned_to = incident.get("assigned_to")
        if assigned_to:
            socketio.emit("new_incident", payload, to=f"user:{assigned_to}")
    except Exception as exc:
        _LOGGER.debug("SocketIO emit skipped/failed: %s", exc.__class__.__name__)


def emit_tab_response_update(
    *,
    command_id: str,
    device_id: str,
    status: str,
    detail: str,
    lab_code: str = "",
) -> None:
    """Notify administrators in real time when an automatic close_tab completes or fails."""
    payload = {
        "command_id": command_id,
        "device_id": device_id,
        "status": status,
        "detail": detail,
        "lab_code": lab_code,
    }
    try:
        socketio.emit("tab_response_update", payload, to="admins")
        if lab_code:
            socketio.emit("tab_response_update", payload, to=f"lab:{lab_code}")
    except Exception as exc:
        _LOGGER.debug("SocketIO tab_response_update skipped/failed: %s", exc.__class__.__name__)
