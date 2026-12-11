"""Role-based access control (RBAC) definitions and permission mappings."""

from __future__ import annotations

VALID_ROLES: tuple[str, ...] = (
    "super_admin",
    "college_admin",
    "faculty",
    "lab_admin",
    "user",
)

ROLE_LABELS: dict[str, str] = {
    "super_admin": "Super Admin",
    "college_admin": "Admin",
    "faculty": "Faculty",
    "lab_admin": "Lab Admin",
    "user": "User",
}

_ROLE_ALIASES: dict[str, str] = {
    "super_admin": "super_admin",
    "super admin": "super_admin",
    "superadmin": "super_admin",
    "college_admin": "college_admin",
    "college admin": "college_admin",
    "admin": "college_admin",
    "faculty": "faculty",
    "lab_admin": "lab_admin",
    "lab admin": "lab_admin",
    "user": "user",
}


def normalize_role(raw_role: str | None) -> str:
    """Normalize a role name or display label to a canonical role key."""
    key = str(raw_role or "").strip().lower().replace("-", " ")
    return _ROLE_ALIASES.get(key, key)

ALL_PERMISSIONS: frozenset[str] = frozenset(
    {
        "users.manage",
        "devices.manage",
        "devices.view",
        "incidents.view_all",
        "incidents.view_assigned",
        "timetable.manage",
        "reports.view",
        "commands.warn",
        "commands.kill_process",
        "commands.lock",
        "commands.unlock",
        "commands.block_domain",
        "commands.unblock_domain",
        "commands.close_tab",
        "audit.view",
        "settings.manage",
    }
)

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "super_admin": ALL_PERMISSIONS,
    "college_admin": frozenset(
        {
            "users.manage",
            "devices.manage",
            "devices.view",
            "incidents.view_all",
            "timetable.manage",
            "reports.view",
            "commands.warn",
            "commands.kill_process",
            "commands.lock",
            "commands.unlock",
            "commands.block_domain",
            "commands.unblock_domain",
            "commands.close_tab",
            "audit.view",
        }
    ),
    "faculty": frozenset(
        {
            "devices.view",
            "incidents.view_assigned",
            "reports.view",
            "commands.warn",
            "commands.kill_process",
            "commands.lock",
            "commands.unlock",
        }
    ),
    "lab_admin": frozenset(
        {
            "devices.manage",
            "devices.view",
            "incidents.view_assigned",
            "timetable.manage",
            "reports.view",
            "commands.warn",
            "commands.kill_process",
            "commands.lock",
            "commands.unlock",
            "commands.block_domain",
            "commands.unblock_domain",
            "commands.close_tab",
        }
    ),
    "user": frozenset(),
}


def get_permissions_for_role(role: str | None) -> frozenset[str]:
    """Return the permission set granted to the given role."""
    if not role:
        return frozenset()
    return ROLE_PERMISSIONS.get(role, frozenset())


def role_has_permission(role: str | None, permission: str) -> bool:
    """Return True if the role includes the requested permission string."""
    return permission in get_permissions_for_role(role)
