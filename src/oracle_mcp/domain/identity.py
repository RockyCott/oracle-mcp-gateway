from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class AuthenticationProvider(StrEnum):
    KEYCLOAK = "keycloak"
    ORACLE = "oracle"
    LOCAL = "local"


@dataclass(frozen=True, slots=True)
class Principal:
    """Provider-neutral, authenticated application identity."""

    internal_id: uuid.UUID | None
    provider: AuthenticationProvider
    external_subject: str
    authority: str
    display_name: str | None
    roles: frozenset[str]
    scopes: frozenset[str]
    authenticated_at: datetime | None = None
    session_id: str | None = None
    # OAuth bearer tokens limit the role grant; browser sessions carry no OAuth scopes.
    scope_limited: bool = True
    # Verified OAuth client, independent of chat, transport, or browser session IDs.
    client_id: str | None = None

    @property
    def stable_key(self) -> tuple[str, str]:
        return self.authority, self.external_subject

    @property
    def issuer(self) -> str:
        """Compatibility name used by attribution and audit infrastructure."""
        return self.authority

    @property
    def subject(self) -> str:
        """Compatibility name used by attribution and audit infrastructure."""
        return self.external_subject

    @property
    def username(self) -> str | None:
        """Display-only compatibility name; never use it as an identity key."""
        return self.display_name

    def to_payload(self) -> dict[str, Any]:
        """Serialize the verified principal for server-side session storage."""
        return {
            "internal_id": str(self.internal_id) if self.internal_id else None,
            "provider": self.provider.value,
            "external_subject": self.external_subject,
            "authority": self.authority,
            "display_name": self.display_name,
            "roles": sorted(self.roles),
            "scopes": sorted(self.scopes),
            "authenticated_at": (
                self.authenticated_at.timestamp() if self.authenticated_at else None
            ),
            "session_id": self.session_id,
            "scope_limited": self.scope_limited,
            "client_id": self.client_id,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> Principal:
        authenticated_at = payload.get("authenticated_at")
        internal_id = payload.get("internal_id")
        return cls(
            internal_id=uuid.UUID(internal_id) if internal_id else None,
            provider=AuthenticationProvider(payload["provider"]),
            external_subject=payload["external_subject"],
            authority=payload["authority"],
            display_name=payload.get("display_name"),
            roles=frozenset(payload.get("roles", [])),
            scopes=frozenset(payload.get("scopes", [])),
            authenticated_at=(
                datetime.fromtimestamp(authenticated_at, tz=UTC)
                if authenticated_at is not None
                else None
            ),
            session_id=payload.get("session_id"),
            scope_limited=bool(payload.get("scope_limited", True)),
            client_id=payload.get("client_id"),
        )
