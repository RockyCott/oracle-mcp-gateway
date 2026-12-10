from __future__ import annotations

import uuid
from dataclasses import dataclass, replace

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.errors import AuthorizationError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.infrastructure.postgres.repositories import PrincipalRepository


@dataclass(frozen=True, slots=True)
class ResolvedIdentity:
    user_id: uuid.UUID
    principal: Principal


class IdentityService:
    """Attach local account state and locally assigned roles to a verified principal."""

    def __init__(self, principals: PrincipalRepository, settings: Settings) -> None:
        self._principals = principals
        self._settings = settings

    async def login(self, principal: Principal) -> ResolvedIdentity:
        await self._principals.upsert(principal)
        return await self.resolve(principal)

    async def resolve(self, principal: Principal) -> ResolvedIdentity:
        user_id, disabled, roles = await self._principals.state(principal)
        if disabled:
            raise AuthorizationError("ACCOUNT_DISABLED", "The application account is disabled.")
        authentication_roles = principal.roles
        if principal.provider is AuthenticationProvider.ORACLE:
            # Remembered sessions may predate changes to the Oracle role mapping.
            authentication_roles = frozenset({"oracle-user"}) | self._settings.oracle_roles(
                principal.display_name or ""
            )
        return ResolvedIdentity(user_id, replace(principal, roles=authentication_roles | roles))
