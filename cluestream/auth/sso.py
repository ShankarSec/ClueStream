"""Single Sign-On (SSO) / OpenID Connect (OIDC) framework for ClueStream (Phase 7).

Provides an abstract base class and a stub OIDC provider implementation.
Intended for future integration with enterprise identity providers
(Okta, Azure AD, Keycloak, etc.).

No external dependencies are required; the stub raises NotImplementedError
until an OIDC library (e.g., pyoidc, authlib) is integrated.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Optional

LOG = logging.getLogger(__name__)

__all__ = [
    "SSOProvider",
    "OIDCProvider",
    "SSOError",
]


class SSOError(Exception):
    """Raised for SSO-related errors."""


class SSOProvider:
    """Base class for SSO authentication providers.

    Subclasses implement the provider-specific authorization flow and
    callback handling.
    """

    def __init__(self, provider_config: Dict[str, Any]):
        self.config = provider_config
        self.provider_name = str(provider_config.get("name", "sso"))

    def get_authorization_url(
        self,
        redirect_uri: str,
        state: Optional[str] = None,
    ) -> str:
        """Return the URL to redirect the user to for SSO login.

        Args:
            redirect_uri: Callback URL after successful authentication.
            state: Opaque state value for CSRF protection.

        Returns:
            Authorization URL string.
        """
        raise NotImplementedError(
            f"{self.provider_name} does not implement get_authorization_url"
        )

    def handle_callback(
        self,
        authorization_code: str,
        redirect_uri: str,
    ) -> Dict[str, Any]:
        """Handle the SSO callback and return user information.

        Args:
            authorization_code: Code returned by the identity provider.
            redirect_uri: The same redirect_uri used in the authorization request.

        Returns:
            Dict with user info (username, email, groups, etc.).
        """
        raise NotImplementedError(
            f"{self.provider_name} does not implement handle_callback"
        )

    def logout_url(
        self,
        id_token_hint: Optional[str] = None,
        post_logout_redirect_uri: Optional[str] = None,
    ) -> Optional[str]:
        """Return the SSO logout URL, or None if not supported."""
        return None


class OIDCProvider(SSOProvider):
    """OpenID Connect provider implementation (stub).

    This is a placeholder. To enable real OIDC, integrate an OIDC library
    (e.g., pyoidc, authlib) and implement the authorization code flow:

    1. Redirect user to OP authorization endpoint
    2. Receive authorization code at redirect URI
    3. Exchange code for tokens at token endpoint
    4. Retrieve user info from userinfo endpoint
    """

    def __init__(self, provider_config: Dict[str, Any]):
        super().__init__(provider_config)
        self.discovery_url = str(provider_config.get("discovery_url", ""))
        self.client_id = str(provider_config.get("client_id", ""))
        self.client_secret = str(provider_config.get("client_secret", ""))
        LOG.warning(
            "OIDCProvider is a stub; real OIDC integration requires an OIDC library"
        )

    def get_authorization_url(
        self,
        redirect_uri: str,
        state: Optional[str] = None,
    ) -> str:
        raise SSOError(
            "OIDC not yet implemented. Install an OIDC library (pyoidc/authlib) "
            "and configure discovery_url, client_id, and client_secret."
        )

    def handle_callback(
        self,
        authorization_code: str,
        redirect_uri: str,
    ) -> Dict[str, Any]:
        raise SSOError(
            "OIDC callback handling not yet implemented."
        )
