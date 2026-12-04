"""Role-Based Access Control (RBAC) for ClueStream (Phase 7).

Defines roles, permissions, and access-checking logic. Designed to be
shared between the web dashboard and REST API.

Roles (in hierarchy order):
    * Admin       — Full access to all endpoints and admin functions
    * Analyst Manager — Can manage users, cases, and view all data
    * Analyst     — Can view and create cases, view alerts and IOCs
    * Auditor     — Read-only access to all data
"""
from __future__ import annotations

from typing import Dict, Set

__all__ = [
    "Role",
    "ROLE_HIERARCHY",
    "ROLE_PERMISSIONS",
    "DEFAULT_ROLE",
    "has_permission",
    "role_rank",
    "can_manage_users",
    "can_create_cases",
    "can_view_all_data",
]


# ── Role definitions ─────────────────────────────────────────────────────────

class Role(str):
    """User role type."""

    ADMIN = "Admin"
    ANALYST_MANAGER = "Analyst Manager"
    ANALYST = "Analyst"
    AUDITOR = "Auditor"


DEFAULT_ROLE = Role.ANALYST

# Higher number = more privileges
ROLE_HIERARCHY: Dict[str, int] = {
    Role.AUDITOR: 1,
    Role.ANALYST: 2,
    Role.ANALYST_MANAGER: 3,
    Role.ADMIN: 4,
}

# Permissions granted to each role
ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    Role.AUDITOR: {
        "alerts:read",
        "iocs:read",
        "cases:read",
        "evidence:read",
        "dashboard:view",
        "reports:generate",
        "audit:read",
    },
    Role.ANALYST: {
        "alerts:read",
        "alerts:write",
        "iocs:read",
        "iocs:write",
        "cases:read",
        "cases:write",
        "evidence:read",
        "evidence:write",
        "dashboard:view",
        "reports:generate",
        "upload:logs",
    },
    Role.ANALYST_MANAGER: {
        "users:read",
        "users:write",
        "cases:assign",
        "cases:close",
        "dashboard:manage",
        "reports:manage",
        "storage:manage",
    },
    Role.ADMIN: {
        "*",
    },
}

# Build unions: manager inherits analyst, admin inherits manager
ROLE_PERMISSIONS[Role.ANALYST_MANAGER] |= ROLE_PERMISSIONS[Role.ANALYST]
ROLE_PERMISSIONS[Role.ADMIN] |= ROLE_PERMISSIONS[Role.ANALYST_MANAGER]


# ── Access check helpers ─────────────────────────────────────────────────────

def role_rank(role: str) -> int:
    """Return the numeric privilege rank of a role (higher = more privileged)."""
    return ROLE_HIERARCHY.get(role, 0)


def has_permission(
    user_role: str,
    permission: str,
) -> bool:
    """Check whether a role has a specific permission.

    Admin role ("*") implicitly has all permissions.
    """
    if not user_role:
        return False
    perms = ROLE_PERMISSIONS.get(user_role, set())
    if "*" in perms:
        return True
    return permission in perms


def can_manage_users(user_role: str) -> bool:
    """Check whether a role can create/modify user accounts."""
    return has_permission(user_role, "users:write")


def can_create_cases(user_role: str) -> bool:
    """Check whether a role can create investigation cases."""
    return has_permission(user_role, "cases:write")


def can_view_all_data(user_role: str) -> bool:
    """Check whether a role can view all data (including audit logs)."""
    return has_permission(user_role, "audit:read")


def require_role(
    user_role: str,
    required_role: str,
) -> bool:
    """Check whether a user's role meets or exceeds the required role.

    Uses role hierarchy ranking.
    """
    return role_rank(user_role) >= role_rank(required_role)


__all__.extend([
    "has_permission",
    "role_rank",
    "can_manage_users",
    "can_create_cases",
    "can_view_all_data",
    "require_role",
])
