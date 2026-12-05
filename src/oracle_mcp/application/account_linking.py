from __future__ import annotations

import asyncio
import hashlib
import secrets
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol

from oracle_mcp.domain.account_linking import AccountLinkChallenge, ChallengeStatus
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal


class ChallengeRepository(Protocol):
    async def add(self, challenge: AccountLinkChallenge) -> None: ...

    async def get(self, hashed: str) -> AccountLinkChallenge | None: ...

    async def update_atomically(
        self,
        hashed: str,
        transform: Callable[[AccountLinkChallenge | None], AccountLinkChallenge],
    ) -> AccountLinkChallenge: ...


class InMemoryChallengeRepository:
    """Atomic challenge repository used exclusively by unit tests."""

    def __init__(self) -> None:
        self._by_hash: dict[str, AccountLinkChallenge] = {}
        self._lock = asyncio.Lock()

    async def add(self, challenge: AccountLinkChallenge) -> None:
        async with self._lock:
            if challenge.token_hash in self._by_hash:
                raise RuntimeError("challenge token collision")
            self._by_hash[challenge.token_hash] = challenge

    async def get(self, hashed: str) -> AccountLinkChallenge | None:
        async with self._lock:
            return self._by_hash.get(hashed)

    async def update_atomically(
        self,
        hashed: str,
        transform: Callable[[AccountLinkChallenge | None], AccountLinkChallenge],
    ) -> AccountLinkChallenge:
        async with self._lock:
            updated = transform(self._by_hash.get(hashed))
            self._by_hash[hashed] = updated
            return updated


class AccountLinkService:
    def __init__(self, repository: ChallengeRepository, ttl_seconds: int) -> None:
        self._repository = repository
        self._ttl = ttl_seconds

    async def issue(
        self,
        principal: Principal,
        connection_id: str,
        *,
        now: datetime | None = None,
    ) -> tuple[AccountLinkChallenge, str]:
        instant = now or datetime.now(UTC)
        token = secrets.token_urlsafe(32)
        challenge = AccountLinkChallenge(
            challenge_id=str(uuid.uuid4()),
            token_hash=_hash_token(token),
            principal_key=principal.stable_key,
            connection_id=connection_id,
            session_id=principal.session_id,
            status=ChallengeStatus.PENDING,
            expires_at=instant + timedelta(seconds=self._ttl),
            created_at=instant,
        )
        await self._repository.add(challenge)
        return challenge, token

    async def inspect(self, token: str, principal: Principal) -> AccountLinkChallenge:
        """Read a pending challenge for display without changing any state."""
        challenge = await self._repository.get(_hash_token(token))
        if challenge is None or challenge.principal_key != principal.stable_key:
            # Unknown and foreign challenges are indistinguishable on purpose.
            raise OracleMCPError(
                "ACCOUNT_LINK_CHALLENGE_INVALID", "The account-link challenge is invalid.", 404
            )
        if challenge.is_expired():
            raise OracleMCPError(
                "ACCOUNT_LINK_CHALLENGE_EXPIRED", "The account-link challenge expired.", 410
            )
        if challenge.status is not ChallengeStatus.PENDING:
            raise OracleMCPError(
                "ACCOUNT_LINK_CHALLENGE_USED",
                "The account-link challenge is no longer pending.",
                409,
            )
        return challenge

    async def consume(
        self,
        token: str,
        principal: Principal,
        connection_id: str,
        *,
        now: datetime | None = None,
        require_session: bool = True,
    ) -> AccountLinkChallenge:
        """Consume a challenge exactly once.

        The portal passes ``require_session=False``: its browser session is a separate,
        fresh authentication of the same principal, never the MCP session itself. The
        resulting session-bound credential still belongs to the challenge's session.
        """
        instant = now or datetime.now(UTC)

        def consume_pending(challenge: AccountLinkChallenge | None) -> AccountLinkChallenge:
            if challenge is None:
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_INVALID", "The account-link challenge is invalid.", 404
                )
            if challenge.principal_key != principal.stable_key:
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_FORBIDDEN",
                    "The account-link challenge belongs to another principal.",
                    403,
                )
            if challenge.connection_id != connection_id:
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_FORBIDDEN",
                    "The account-link challenge belongs to another connection.",
                    403,
                )
            if (
                require_session
                and challenge.session_id is not None
                and challenge.session_id != principal.session_id
            ):
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_FORBIDDEN",
                    "The account-link challenge belongs to another session.",
                    403,
                )
            if challenge.is_expired(instant):
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_EXPIRED", "The account-link challenge expired.", 410
                )
            if challenge.status is not ChallengeStatus.PENDING:
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_USED",
                    "The account-link challenge is no longer pending.",
                    409,
                )
            return challenge.consume(instant)

        return await self._repository.update_atomically(_hash_token(token), consume_pending)

    async def cancel(
        self, token: str, principal: Principal, connection_id: str
    ) -> AccountLinkChallenge:
        def cancel_pending(challenge: AccountLinkChallenge | None) -> AccountLinkChallenge:
            if challenge is None or challenge.principal_key != principal.stable_key:
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_INVALID", "The account-link challenge is invalid.", 404
                )
            if challenge.connection_id != connection_id:
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_FORBIDDEN",
                    "The account-link challenge belongs to another connection.",
                    403,
                )
            if challenge.status is not ChallengeStatus.PENDING:
                raise OracleMCPError(
                    "ACCOUNT_LINK_CHALLENGE_USED",
                    "The account-link challenge is no longer pending.",
                    409,
                )
            return challenge.cancel()

        return await self._repository.update_atomically(_hash_token(token), cancel_pending)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
