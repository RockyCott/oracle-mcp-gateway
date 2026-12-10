from __future__ import annotations

import hmac
import uuid
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any

from fastmcp.server.auth import (
    AccessToken,
    AuthProvider,
    JWTVerifier,
    RemoteAuthProvider,
    TokenVerifier,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.application.authorization import SUPPORTED_SCOPES
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.infrastructure.encryption import CredentialCipher
from oracle_mcp.infrastructure.oauth_provider import PostgresOAuthProvider
from oracle_mcp.infrastructure.postgres.repositories import LoginTransactionRepository


def build_auth_provider(
    settings: Settings,
    registry: ConnectionRegistry | None = None,
    sessions: async_sessionmaker[AsyncSession] | None = None,
) -> AuthProvider:
    """Build exactly the configured provider; provider fallback is forbidden."""
    if settings.auth_provider is AuthenticationProvider.KEYCLOAK:
        return _build_keycloak_provider(settings)
    if settings.auth_provider is AuthenticationProvider.LOCAL:
        return LocalTokenVerifier(settings)
    if registry is None or sessions is None:
        raise ValueError("Oracle authentication requires the registry and durable storage")
    eligible = {
        connection.id
        for connection in registry.list_available()
        if connection.authentication_enabled
    }
    configured = set(settings.oracle_auth_connection_ids)
    if not configured or not configured.issubset(eligible):
        raise ValueError("Oracle authentication targets must be enabled and explicitly eligible")
    if len(settings.resolve_secret("web_session_secret")) < 32:
        raise ValueError("Oracle authentication requires a 32-character web session secret")
    transactions = LoginTransactionRepository(
        sessions, lambda: CredentialCipher(settings.resolve_secret("encryption_keys"))
    )
    return PostgresOAuthProvider(settings, sessions, transactions, list(SUPPORTED_SCOPES))


class LocalTokenVerifier(TokenVerifier):
    """Authenticate the loopback MCP client independently of the Oracle credential."""

    def __init__(self, settings: Settings) -> None:
        super().__init__(required_scopes=["oracle:read"])
        key = settings.resolve_secret("local_mcp_token").encode()
        self._digest = sha256(key).digest()
        self._browser_session_key = hmac.digest(
            key, b"Oracle MCP local browser session", "sha256"
        ).hex()
        self._username = settings.resolve_secret("local_username").strip() or "personal"
        self._authority = (
            "urn:oracle-mcp:local"
            if settings.local_portal_enabled
            else f"urn:oracle-mcp:local:{settings.local_connection_id}"
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        if not hmac.compare_digest(self._digest, sha256(token.encode()).digest()):
            return None
        return AccessToken(
            token=token,
            subject=self._username,
            client_id="oracle-personal",
            scopes=["oracle:read"],
            claims={
                "iss": self._authority,
                "sub": self._username,
                "preferred_username": self._username,
                "roles": ["oracle-user"],
            },
        )

    async def browser_principal(self, key: str) -> Principal | None:
        token = await self.verify_token(key)
        if token is None:
            return None
        principal = principal_from_access_token(token, AuthenticationProvider.LOCAL)
        return replace(
            principal,
            display_name="Personal workspace",
            scope_limited=False,
            session_id=self._browser_session_key,
        )

    def valid_browser_session(self, principal: Principal) -> bool:
        return (
            principal.provider is AuthenticationProvider.LOCAL
            and principal.authority == self._authority
            and principal.external_subject == self._username
            and hmac.compare_digest(principal.session_id or "", self._browser_session_key)
        )


def _build_keycloak_provider(settings: Settings) -> AuthProvider:
    realm_url = str(settings.oidc_realm_url).rstrip("/")
    public_base_url = str(settings.public_base_url).rstrip("/")
    verifier = JWTVerifier(
        jwks_uri=settings.jwks_url,
        issuer=realm_url,
        audience=settings.oidc_audience,
        required_scopes=settings.oidc_required_scopes,
        base_url=public_base_url,
    )
    return RemoteAuthProvider(
        token_verifier=verifier,
        authorization_servers=[settings.oidc_realm_url],
        base_url=public_base_url,
        resource_base_url=public_base_url,
        resource_name="Oracle MCP",
        scopes_supported=list(SUPPORTED_SCOPES),
        # Clients follow the challenge, so the optional change scope is offered up front.
        # Roles and human approval still decide what it can be used for.
        challenge_scopes=list(SUPPORTED_SCOPES),
        required_scopes=settings.oidc_required_scopes,
    )


def principal_from_access_token(
    token: AccessToken | None, provider: AuthenticationProvider
) -> Principal:
    """Translate verified transport claims into the application principal contract."""
    if token is None:
        raise OracleMCPError("AUTHENTICATION_REQUIRED", "Authentication is required.", 401)
    claims: dict[str, Any] = token.claims or {}
    issuer = claims.get("iss")
    subject = claims.get("sub") or token.subject
    if not isinstance(issuer, str) or not isinstance(subject, str):
        raise OracleMCPError(
            "AUTHENTICATION_REQUIRED", "Validated identity claims are missing.", 401
        )
    if claims.get("typ") in {"ID", "Refresh", "Logout"}:
        raise OracleMCPError("AUTHENTICATION_REQUIRED", "An access token is required.", 401)
    realm_access = claims.get("realm_access", {})
    claim_roles = realm_access.get("roles", []) if isinstance(realm_access, dict) else []
    direct_roles = claims.get("roles", [])
    roles = claim_roles if provider is AuthenticationProvider.KEYCLOAK else direct_roles
    authenticated_at = _timestamp_claim(claims.get("auth_time"))
    internal_id = claims.get("principal_id")
    try:
        parsed_internal_id = None if internal_id is None else uuid.UUID(internal_id)
    except (ValueError, TypeError, AttributeError):
        raise OracleMCPError(
            "AUTHENTICATION_REQUIRED", "The local principal identifier is invalid.", 401
        ) from None
    return Principal(
        internal_id=parsed_internal_id,
        provider=provider,
        external_subject=subject,
        authority=issuer,
        display_name=_optional_string(
            claims.get("preferred_username") or claims.get("name") or claims.get("display_name")
        ),
        roles=frozenset(str(role) for role in roles if isinstance(role, str)),
        scopes=frozenset(token.scopes),
        authenticated_at=authenticated_at,
        session_id=_optional_string(claims.get("sid")),
        client_id=(
            _optional_string(claims.get("azp"))
            if provider is AuthenticationProvider.KEYCLOAK
            else token.client_id
        ),
    )


def _timestamp_claim(value: object) -> datetime | None:
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, tz=UTC)
    return None


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) else None
