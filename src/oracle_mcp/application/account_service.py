from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from oracle_mcp.application.account_linking import AccountLinkService
from oracle_mcp.application.authorization import AuthorizationService, Capability
from oracle_mcp.application.credential_service import CredentialService
from oracle_mcp.application.identity_service import ResolvedIdentity
from oracle_mcp.application.operations import append_required
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.account_linking import AccountLinkChallenge, ChallengeStatus
from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.credentials import CredentialMode, CredentialPersistence
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.oracle.manager import OraclePoolManager, validate_login
from oracle_mcp.infrastructure.postgres.repositories import (
    AuditRecord,
    AuditRepository,
    PostgresChallengeRepository,
    ThrottleRepository,
)


@dataclass(frozen=True, slots=True)
class IssuedLink:
    challenge_id: str
    url: str
    expires_at: datetime


class AccountService:
    """Link, reauthenticate, and revoke personal Oracle accounts."""

    def __init__(
        self,
        settings: Settings,
        registry: ConnectionRegistry,
        authorization: AuthorizationService,
        credentials: CredentialService,
        links: AccountLinkService,
        challenges: PostgresChallengeRepository,
        throttle: ThrottleRepository,
        pools: OraclePoolManager,
        audit: AuditRepository,
    ) -> None:
        self._settings = settings
        self._registry = registry
        self._authorization = authorization
        self._credentials = credentials
        self._links = links
        self._challenges = challenges
        self._throttle = throttle
        self._pools = pools
        self._audit = audit

    def _linkable(self, principal: Principal, connection_id: str) -> DatabaseConnection:
        connection = self._registry.get(connection_id)
        self._authorization.require(principal, connection, Capability.ACCOUNT_MANAGE)
        self._authorization.require(principal, connection, Capability.METADATA_READ)
        return connection

    async def request_link(self, principal: Principal, connection_id: str) -> IssuedLink:
        connection = self._linkable(principal, connection_id)
        challenge, token = await self._links.issue(principal, connection.id)
        await self._record(principal, "account.link_requested", "succeeded", connection)
        return IssuedLink(
            challenge.challenge_id,
            f"{self._settings.base_url}/portal/accounts/link/{token}",
            challenge.expires_at,
        )

    async def link_status(self, principal: Principal, challenge_id: uuid.UUID) -> dict[str, Any]:
        challenge = await self._challenges.get_by_id(challenge_id)
        if challenge is None or challenge.principal_key != principal.stable_key:
            raise OracleMCPError("ACCOUNT_LINK_CHALLENGE_INVALID", "Unknown link request.", 404)
        status = (
            "expired"
            if challenge.status is ChallengeStatus.PENDING and challenge.is_expired()
            else challenge.status.value
        )
        return {
            "challenge_id": challenge.challenge_id,
            "connection_id": challenge.connection_id,
            "link_status": "completed" if status == "consumed" else status,
            "expires_at": challenge.expires_at.isoformat(),
        }

    async def inspect(
        self, principal: Principal, token: str
    ) -> tuple[AccountLinkChallenge, DatabaseConnection]:
        challenge = await self._links.inspect(token, principal)
        return challenge, self._linkable(principal, challenge.connection_id)

    async def complete_challenge(
        self,
        identity: ResolvedIdentity,
        token: str,
        username: str,
        password: str,
        persistence: CredentialPersistence,
    ) -> DatabaseConnection:
        challenge, connection = await self.inspect(identity.principal, token)
        await self._validate(identity.principal, connection, username, password)
        # Consumed only after Oracle accepts, so a typo does not burn the challenge;
        # throttling bounds the attempts.
        await self._links.consume(token, identity.principal, connection.id, require_session=False)
        await self.store_validated(
            identity, connection, username, password, persistence, challenge.session_id
        )
        return connection

    async def link_directly(
        self,
        identity: ResolvedIdentity,
        connection_id: str,
        username: str,
        password: str,
        persistence: CredentialPersistence,
    ) -> DatabaseConnection:
        """Portal-initiated link; the browser session is the verified principal."""
        connection = self._linkable(identity.principal, connection_id)
        await self._validate(identity.principal, connection, username, password)
        await self.store_validated(
            identity,
            connection,
            username,
            password,
            persistence,
            identity.principal.session_id,
        )
        return connection

    async def revoke(self, principal: Principal, binding_id: uuid.UUID, *, remove: bool) -> None:
        connection_id = (
            await self._credentials.remove(principal, binding_id)
            if remove
            else await self._credentials.revoke(principal, binding_id)
        )
        await self._pools.invalidate_binding(str(binding_id))
        await self._record(
            principal,
            "account.removed" if remove else "account.revoked",
            "succeeded",
            None,
            connection_id=connection_id,
        )

    async def revoke_session(self, session_id: str, reason: str) -> None:
        """OAuth revocation hook: credentials bound to the session die with it."""
        for binding_id in await self._credentials.revoke_session(session_id):
            await self._pools.invalidate_binding(binding_id)
            await append_required(
                self._audit,
                AuditRecord(
                    event_type="account.session_credential_revoked",
                    outcome="succeeded",
                    correlation_id=uuid.uuid4(),
                    details={"reason": reason},
                ),
            )

    async def admin_revoke_user(self, actor: Principal, user_id: uuid.UUID) -> int:
        self._authorization.require_global(actor, Capability.USER_MANAGE)
        revoked = await self._credentials.admin_revoke_user(user_id)
        for binding_id in revoked:
            await self._pools.invalidate_binding(binding_id)
        await self._record(
            actor,
            "admin.credentials_revoked",
            "succeeded",
            None,
            details={"user_id": str(user_id), "count": len(revoked)},
        )
        return len(revoked)

    async def _validate(
        self, principal: Principal, connection: DatabaseConnection, username: str, password: str
    ) -> None:
        shared = self._settings.resolve_secret("prod_shared_username")
        if shared and username.strip().upper() == shared.upper():
            raise OracleMCPError(
                "OPERATION_FORBIDDEN",
                "The shared technical account cannot be linked as a personal account.",
                403,
            )
        await self._throttle.hit("oracle-link", f"{connection.id}|{username}")
        await self._throttle.hit("oracle-link-user", "|".join(principal.stable_key))
        accepted = await validate_login(self._settings, connection, username.strip(), password)
        if not accepted:
            await self._record(principal, "account.linked", "failed", connection)
            raise OracleMCPError(
                "ORACLE_CREDENTIAL_REJECTED", "Oracle rejected the credentials.", 401
            )
        await self._throttle.clear("oracle-link", f"{connection.id}|{username}")
        await self._throttle.clear("oracle-link-user", "|".join(principal.stable_key))

    async def store_validated(
        self,
        identity: ResolvedIdentity,
        connection: DatabaseConnection,
        username: str,
        password: str,
        persistence: CredentialPersistence,
        session_id: str | None,
    ) -> None:
        """Save an account after successful Oracle authentication and retire its old pool."""
        binding_id = await self._credentials.store(
            identity.principal,
            identity.user_id,
            connection,
            username,
            password,
            persistence,
            session_id=session_id,
        )
        await self._pools.invalidate_binding(binding_id)
        await self._record(
            identity.principal,
            "account.linked",
            "succeeded",
            connection,
            details={"persistence": persistence.value},
        )

    async def _record(
        self,
        principal: Principal,
        event: str,
        outcome: str,
        connection: DatabaseConnection | None,
        *,
        connection_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        await append_required(
            self._audit,
            AuditRecord(
                event_type=event,
                outcome=outcome,
                correlation_id=uuid.uuid4(),
                principal=principal,
                connection_id=connection.id if connection else connection_id,
                environment=connection.environment.value if connection else None,
                credential_mode=CredentialMode.PERSONAL.value,
                details=details or {},
            ),
        )
