"""ClueStream authentication package (Phase 7).

Provides password hashing, session management, RBAC, MFA (TOTP), and
SSO/OIDC support. Offline mode uses single-user auth; live mode enables
multi-user with full access control.

Submodules:
    * validation  — Input validation for network-facing endpoints
    * service     — AuthService: password hashing, sessions, user management
    * rbac        — Role-Based Access Control (roles, permissions)
    * mfa         — TOTP multi-factor authentication
    * sso         — SSO/OIDC framework (stub)
"""
from __future__ import annotations

from .rbac import (
    Role,
    ROLE_HIERARCHY,
    ROLE_PERMISSIONS,
    DEFAULT_ROLE,
    has_permission,
    role_rank,
    can_manage_users,
    can_create_cases,
    can_view_all_data,
    require_role,
)
from .service import (
    AuthService,
    PBKDF2_ROUNDS,
    PASSWORD_ENTROPY_BYTES,
    SESSION_IDLE_TIMEOUT,
)
from .mfa import (
    MFAService,
    TOTP_INTERVAL,
    TOTP_DIGITS,
    totp_generate_secret,
    totp_generate_code,
    totp_verify_code,
    get_provisioning_uri,
)
from .sso import (
    SSOProvider,
    OIDCProvider,
    SSOError,
)
from .validation import (
    validate_username,
    validate_password,
    validate_filename,
    validate_ip_address,
    validate_role,
    validate_csrf_token,
    validate_event_payload_size,
    validate_pagination,
    sanitize_redirect_url,
)

__all__ = [
    # RBAC
    "Role",
    "ROLE_HIERARCHY",
    "ROLE_PERMISSIONS",
    "DEFAULT_ROLE",
    "has_permission",
    "role_rank",
    "can_manage_users",
    "can_create_cases",
    "can_view_all_data",
    "require_role",
    # Service
    "AuthService",
    "PBKDF2_ROUNDS",
    "PASSWORD_ENTROPY_BYTES",
    "SESSION_IDLE_TIMEOUT",
    # MFA
    "MFAService",
    "TOTP_INTERVAL",
    "TOTP_DIGITS",
    "totp_generate_secret",
    "totp_generate_code",
    "totp_verify_code",
    "get_provisioning_uri",
    # SSO
    "SSOProvider",
    "OIDCProvider",
    "SSOError",
    # Validation
    "validate_username",
    "validate_password",
    "validate_filename",
    "validate_ip_address",
    "validate_role",
    "validate_csrf_token",
    "validate_event_payload_size",
    "validate_pagination",
    "sanitize_redirect_url",
]
