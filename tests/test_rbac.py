"""Role-Based Access Control tests (Phase 8).

Tests role hierarchy, permission checking, and access control helpers.
"""

from cluestream.auth.rbac import (
    DEFAULT_ROLE,
    has_permission,
    role_rank,
    can_manage_users,
    can_create_cases,
    can_view_all_data,
    require_role,
)


class TestRoleHierarchy:
    """Tests for role ranking."""

    def test_role_ranks(self):
        """Each role should have a distinct rank."""
        assert role_rank("Auditor") == 1
        assert role_rank("Analyst") == 2
        assert role_rank("Analyst Manager") == 3
        assert role_rank("Admin") == 4
        assert role_rank("Unknown") == 0

    def test_role_hierarchy_ordering(self):
        """Roles should be ordered by privilege."""
        assert role_rank("Admin") > role_rank("Analyst Manager")
        assert role_rank("Analyst Manager") > role_rank("Analyst")
        assert role_rank("Analyst") > role_rank("Auditor")


class TestPermissionChecking:
    """Tests for permission checking."""

    def test_admin_has_all_permissions(self):
        """Admin role wildcard should grant all permissions."""
        assert has_permission("Admin", "*") is True
        assert has_permission("Admin", "anything:atall") is True
        assert has_permission("Admin", "nonexistent:permission") is True

    def test_analyst_permissions(self):
        """Analyst should have alert, case, IOC, evidence permissions."""
        assert has_permission("Analyst", "alerts:read") is True
        assert has_permission("Analyst", "alerts:write") is True
        assert has_permission("Analyst", "cases:read") is True
        assert has_permission("Analyst", "cases:write") is True
        assert has_permission("Analyst", "iocs:read") is True
        assert has_permission("Analyst", "iocs:write") is True
        assert has_permission("Analyst", "evidence:read") is True
        assert has_permission("Analyst", "evidence:write") is True
        assert has_permission("Analyst", "upload:logs") is True

    def test_analyst_lacks_admin_permissions(self):
        """Analyst should NOT have user management or audit permissions."""
        assert has_permission("Analyst", "users:read") is False
        assert has_permission("Analyst", "users:write") is False
        assert has_permission("Analyst", "audit:read") is False

    def test_auditor_permissions(self):
        """Auditor should have read-only permissions."""
        assert has_permission("Auditor", "alerts:read") is True
        assert has_permission("Auditor", "cases:read") is True
        assert has_permission("Auditor", "evidence:read") is True
        assert has_permission("Auditor", "audit:read") is True
        assert has_permission("Auditor", "alerts:write") is False
        assert has_permission("Auditor", "cases:write") is False

    def test_analyst_manager_inherits_analyst(self):
        """Analyst Manager should inherit all Analyst permissions."""
        assert has_permission("Analyst Manager", "alerts:read") is True
        assert has_permission("Analyst Manager", "cases:write") is True
        assert has_permission("Analyst Manager", "upload:logs") is True

    def test_analyst_manager_additional_permissions(self):
        """Analyst Manager should have user management permissions."""
        assert has_permission("Analyst Manager", "users:read") is True
        assert has_permission("Analyst Manager", "users:write") is True
        assert has_permission("Analyst Manager", "cases:assign") is True
        assert has_permission("Analyst Manager", "cases:close") is True


class TestAccessControlHelpers:
    """Tests for convenience access control functions."""

    def test_can_manage_users(self):
        """can_manage_users should reflect users:write permission."""
        assert can_manage_users("Admin") is True
        assert can_manage_users("Analyst Manager") is True
        assert can_manage_users("Analyst") is False
        assert can_manage_users("Auditor") is False

    def test_can_create_cases(self):
        """can_create_cases should reflect cases:write permission."""
        assert can_create_cases("Admin") is True
        assert can_create_cases("Analyst Manager") is True
        assert can_create_cases("Analyst") is True
        assert can_create_cases("Auditor") is False

    def test_can_view_all_data(self):
        """can_view_all_data should reflect audit:read permission."""
        assert can_view_all_data("Admin") is True
        assert can_view_all_data("Auditor") is True
        assert can_view_all_data("Analyst Manager") is False
        assert can_view_all_data("Analyst") is False

    def test_require_role(self):
        """require_role should compare role ranks."""
        assert require_role("Admin", "Analyst") is True
        assert require_role("Analyst Manager", "Analyst") is True
        assert require_role("Analyst", "Auditor") is True
        assert require_role("Auditor", "Analyst") is False
        assert require_role("Analyst", "Admin") is False
        assert require_role("Auditor", "Admin") is False

    def test_default_role(self):
        """DEFAULT_ROLE should be Analyst."""
        assert DEFAULT_ROLE == "Analyst"
