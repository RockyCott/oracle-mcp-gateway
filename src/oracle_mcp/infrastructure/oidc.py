"""Confidential OIDC web client for Keycloak browser login."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt import PyJWKClient

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal


@dataclass(frozen=True, slots=True)
class OIDCStart:
    url: str
    state: str
    nonce: str
    verifier: str


class KeycloakWebClient:
    """Authorization Code + PKCE. Redirects are public; token calls use the backchannel."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._jwks = PyJWKClient(settings.jwks_url, cache_keys=True, lifespan=300, timeout=5)

    @property
    def redirect_uri(self) -> str:
        return f"{self._settings.base_url}/auth/callback"

    def start(self) -> OIDCStart:
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self._settings.web_client_id,
                "redirect_uri": self.redirect_uri,
                "scope": "openid profile",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        url = f"{self._settings.realm_url}/protocol/openid-connect/auth?{query}"
        return OIDCStart(url, state, nonce, verifier)

    async def finish(self, code: str, verifier: str, nonce: str) -> Principal:
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
                response = await client.post(
                    f"{self._settings.backchannel_realm_url}/protocol/openid-connect/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": self.redirect_uri,
                        "client_id": self._settings.web_client_id,
                        "client_secret": self._settings.resolve_secret("web_client_secret"),
                        "code_verifier": verifier,
                    },
                )
        except httpx.HTTPError as exc:
            raise OracleMCPError(
                "IDENTITY_PROVIDER_UNAVAILABLE", "The identity provider is unavailable.", 503, True
            ) from exc
        if response.status_code != 200:
            raise OracleMCPError("LOGIN_FAILED", "The identity provider rejected the login.", 401)
        payload = response.json()
        identity = await self._verify(
            str(payload.get("id_token", "")), audience=self._settings.web_client_id
        )
        if not secrets.compare_digest(str(identity.get("nonce", "")), nonce):
            raise OracleMCPError("LOGIN_FAILED", "The login response is not valid.", 401)
        access = await self._verify(str(payload.get("access_token", "")), audience=None)
        if (
            access.get("azp") != self._settings.web_client_id
            or access.get("sub") != identity["sub"]
        ):
            raise OracleMCPError("LOGIN_FAILED", "The login response is not valid.", 401)
        realm_access = access.get("realm_access")
        roles = realm_access.get("roles", []) if isinstance(realm_access, dict) else []
        authenticated = identity.get("auth_time") or identity.get("iat")
        return Principal(
            internal_id=None,
            provider=AuthenticationProvider.KEYCLOAK,
            external_subject=str(identity["sub"]),
            authority=str(identity["iss"]),
            display_name=str(identity.get("preferred_username") or identity.get("name") or "")
            or None,
            roles=frozenset(str(role) for role in roles),
            scopes=frozenset(),
            authenticated_at=(
                datetime.fromtimestamp(float(authenticated), tz=UTC) if authenticated else None
            ),
            session_id=str(identity["sid"]) if identity.get("sid") else None,
            scope_limited=False,
        )

    def logout_url(self) -> str:
        query = urlencode(
            {
                "client_id": self._settings.web_client_id,
                "post_logout_redirect_uri": f"{self._settings.base_url}/",
            }
        )
        return f"{self._settings.realm_url}/protocol/openid-connect/logout?{query}"

    async def _verify(self, token: str, *, audience: str | None) -> dict[str, Any]:
        try:
            key = await asyncio.to_thread(self._jwks.get_signing_key_from_jwt, token)
            claims: dict[str, Any] = jwt.decode(
                token,
                key.key,
                algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"],
                issuer=self._settings.realm_url,
                audience=audience,
                options={
                    "require": ["exp", "iat", "iss", "sub"],
                    "verify_aud": audience is not None,
                },
                leeway=10,
            )
        except jwt.PyJWKClientConnectionError as exc:
            raise OracleMCPError(
                "IDENTITY_PROVIDER_UNAVAILABLE", "The identity provider is unavailable.", 503, True
            ) from exc
        except jwt.PyJWTError as exc:
            raise OracleMCPError("LOGIN_FAILED", "The login response is not valid.", 401) from exc
        return claims
