from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, and_, case, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.domain.account_linking import AccountLinkChallenge, ChallengeStatus
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.encryption import CredentialCipher, EncryptedValue
from oracle_mcp.infrastructure.postgres.models import AccountLinkChallenge as ChallengeRecord
from oracle_mcp.infrastructure.postgres.models import (
    AuditEvent,
    AuthIdentity,
    DatabaseConnectionRecord,
    LoginTransaction,
    RoleAssignment,
    ThrottleCounter,
    User,
)

type Sessions = async_sessionmaker[AsyncSession]


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_reference(session_id: str | None) -> str | None:
    """Short, non-reversible correlation handle that is safe to audit."""
    return token_hash(session_id)[:16] if session_id else None


class PrincipalRepository:
    def __init__(self, sessions: Sessions) -> None:
        self._sessions = sessions

    async def upsert(self, principal: Principal) -> uuid.UUID:
        """Resolve one external identity without merging on display names."""
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            statement = (
                insert(User)
                .values(
                    id=principal.internal_id or uuid.uuid4(),
                    issuer=principal.authority,
                    subject=principal.external_subject,
                    provider=principal.provider.value,
                    display_name=principal.display_name,
                    last_seen_at=now,
                )
                .on_conflict_do_update(
                    constraint="uq_users_identity",
                    set_={"display_name": principal.display_name, "last_seen_at": now},
                )
                .returning(User.id)
            )
            user_id = (await session.execute(statement)).scalar_one()
            identity_statement = (
                insert(AuthIdentity)
                .values(
                    id=uuid.uuid4(),
                    user_id=user_id,
                    provider=principal.provider.value,
                    authority=principal.authority,
                    external_subject=principal.external_subject,
                    display_name=principal.display_name,
                    authenticated_at=principal.authenticated_at,
                )
                .on_conflict_do_update(
                    constraint="uq_auth_identity_external",
                    set_={
                        "display_name": principal.display_name,
                        "authenticated_at": principal.authenticated_at,
                    },
                )
            )
            await session.execute(identity_statement)
            return user_id

    async def state(self, principal: Principal) -> tuple[uuid.UUID, bool, frozenset[str]]:
        """Return (user id, disabled, locally assigned roles)."""
        async with self._sessions() as session:
            user = (
                await session.execute(
                    select(User).where(
                        User.issuer == principal.authority,
                        User.subject == principal.external_subject,
                    )
                )
            ).scalar_one_or_none()
            if user is not None:
                roles = (
                    await session.execute(
                        select(RoleAssignment.role).where(RoleAssignment.user_id == user.id)
                    )
                ).scalars()
                return user.id, user.disabled_at is not None, frozenset(roles)
        return await self.upsert(principal), False, frozenset()


@dataclass(frozen=True, slots=True)
class AuditRecord:
    event_type: str
    outcome: str
    correlation_id: uuid.UUID
    principal: Principal | None = None
    connection_id: str | None = None
    environment: str | None = None
    credential_mode: str | None = None
    operation: str | None = None
    fingerprint: str | None = None
    duration_ms: int | None = None
    row_count: int | None = None
    approval_request_id: uuid.UUID | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AuditFilter:
    since: datetime | None = None
    until: datetime | None = None
    user: str | None = None
    connection_id: str | None = None
    event_type: str | None = None
    outcome: str | None = None
    correlation_id: uuid.UUID | None = None
    subject: tuple[str, str] | None = None


class AuditRepository:
    """Mandatory durable audit sink; persistence failures propagate fail-closed."""

    def __init__(self, sessions: Sessions) -> None:
        self._sessions = sessions

    async def append(self, record: AuditRecord) -> None:
        principal = record.principal
        async with self._sessions.begin() as session:
            session.add(
                AuditEvent(
                    issuer=principal.authority if principal else None,
                    subject=principal.external_subject if principal else None,
                    auth_provider=principal.provider.value if principal else None,
                    display_name=principal.display_name if principal else None,
                    session_ref=session_reference(principal.session_id) if principal else None,
                    connection_public_id=record.connection_id,
                    environment=record.environment,
                    credential_mode=record.credential_mode,
                    event_type=record.event_type,
                    operation=record.operation,
                    fingerprint=record.fingerprint,
                    outcome=record.outcome,
                    correlation_id=record.correlation_id,
                    duration_ms=record.duration_ms,
                    row_count=record.row_count,
                    approval_request_id=record.approval_request_id,
                    details=record.details,
                )
            )

    async def search(
        self, criteria: AuditFilter, *, limit: int, offset: int = 0
    ) -> tuple[list[AuditEvent], int]:
        statement = self._filtered(select(AuditEvent), criteria)
        count = self._filtered(select(func.count(AuditEvent.id)), criteria)
        async with self._sessions() as session:
            total = (await session.execute(count)).scalar_one()
            rows = (
                await session.execute(
                    statement.order_by(AuditEvent.created_at.desc()).limit(limit).offset(offset)
                )
            ).scalars()
            return list(rows), total

    @staticmethod
    def _filtered[*T](statement: Select[*T], criteria: AuditFilter) -> Select[*T]:
        conditions = []
        if criteria.since:
            conditions.append(AuditEvent.created_at >= criteria.since)
        if criteria.until:
            conditions.append(AuditEvent.created_at < criteria.until)
        if criteria.user:
            pattern = f"%{criteria.user.replace('%', '')}%"
            conditions.append(
                or_(AuditEvent.display_name.ilike(pattern), AuditEvent.subject == criteria.user)
            )
        if criteria.subject:
            conditions.append(
                and_(
                    AuditEvent.issuer == criteria.subject[0],
                    AuditEvent.subject == criteria.subject[1],
                )
            )
        if criteria.connection_id:
            conditions.append(AuditEvent.connection_public_id == criteria.connection_id)
        if criteria.event_type:
            conditions.append(AuditEvent.event_type.startswith(criteria.event_type))
        if criteria.outcome:
            conditions.append(AuditEvent.outcome == criteria.outcome)
        if criteria.correlation_id:
            conditions.append(AuditEvent.correlation_id == criteria.correlation_id)
        return statement.where(*conditions)


class ThrottleRepository:
    """Durable attempt counters shared by every worker and replica."""

    def __init__(self, sessions: Sessions, *, attempts: int, window_seconds: int) -> None:
        self._sessions = sessions
        self._attempts = attempts
        self._window = timedelta(seconds=window_seconds)

    async def hit(self, scope: str, identifier: str) -> None:
        """Count an attempt; raise when the window budget is exhausted."""
        key = f"{scope}:{token_hash(identifier.strip().upper())[:40]}"
        now = datetime.now(UTC)
        expired = ThrottleCounter.window_started_at <= now - self._window
        statement = insert(ThrottleCounter).values(key=key, window_started_at=now, attempts=1)
        statement = statement.on_conflict_do_update(
            index_elements=[ThrottleCounter.key],
            set_={
                "attempts": case((expired, 1), else_=ThrottleCounter.attempts + 1),
                "window_started_at": case((expired, now), else_=ThrottleCounter.window_started_at),
            },
        ).returning(ThrottleCounter.attempts)  # type: ignore[assignment]
        async with self._sessions.begin() as session:
            attempts = (await session.execute(statement)).scalar_one()
        if attempts > self._attempts:
            raise OracleMCPError(
                "RATE_LIMIT_EXCEEDED", "Too many attempts. Try again later.", 429, True
            )

    async def clear(self, scope: str, identifier: str) -> None:
        key = f"{scope}:{token_hash(identifier.strip().upper())[:40]}"
        async with self._sessions.begin() as session:
            counter = await session.get(ThrottleCounter, key)
            if counter is not None:
                await session.delete(counter)


@dataclass(frozen=True, slots=True)
class StoredTransaction:
    kind: str
    payload: str
    browser_hash: str | None


class LoginTransactionRepository:
    """Encrypted, expiring, single-use browser transactions."""

    def __init__(self, sessions: Sessions, cipher: Callable[[], CredentialCipher]) -> None:
        self._sessions = sessions
        self._cipher = cipher

    async def add(
        self,
        token: str,
        kind: str,
        payload: str,
        *,
        ttl_seconds: int,
        browser_secret: str | None = None,
    ) -> None:
        encrypted = self._cipher().encrypt(payload)
        async with self._sessions.begin() as session:
            session.add(
                LoginTransaction(
                    token_hash=token_hash(token),
                    kind=kind,
                    browser_hash=token_hash(browser_secret) if browser_secret else None,
                    encrypted_payload=encrypted.ciphertext.encode("ascii"),
                    payload_key_id=encrypted.key_id,
                    expires_at=datetime.now(UTC) + timedelta(seconds=ttl_seconds),
                )
            )

    async def peek(self, token: str, kind: str) -> StoredTransaction | None:
        async with self._sessions() as session:
            record = (
                await session.execute(
                    select(LoginTransaction).where(
                        LoginTransaction.token_hash == token_hash(token),
                        LoginTransaction.kind == kind,
                        LoginTransaction.consumed_at.is_(None),
                        LoginTransaction.expires_at > datetime.now(UTC),
                    )
                )
            ).scalar_one_or_none()
            return self._decode(record) if record is not None else None

    async def consume(self, token: str, kind: str) -> StoredTransaction | None:
        async with self._sessions.begin() as session:
            record = (
                await session.execute(
                    select(LoginTransaction)
                    .where(
                        LoginTransaction.token_hash == token_hash(token),
                        LoginTransaction.kind == kind,
                        LoginTransaction.consumed_at.is_(None),
                        LoginTransaction.expires_at > datetime.now(UTC),
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if record is None:
                return None
            record.consumed_at = datetime.now(UTC)
            return self._decode(record)

    def _decode(self, record: LoginTransaction) -> StoredTransaction:
        payload = self._cipher().decrypt(
            EncryptedValue(record.payload_key_id, record.encrypted_payload.decode("ascii"))
        )
        return StoredTransaction(record.kind, payload, record.browser_hash)


class PostgresChallengeRepository:
    """Durable account-link challenges with row-locked atomic transitions."""

    def __init__(self, sessions: Sessions) -> None:
        self._sessions = sessions

    async def add(self, challenge: AccountLinkChallenge) -> None:
        async with self._sessions.begin() as session:
            user_id = (
                await session.execute(
                    select(User.id).where(
                        User.issuer == challenge.principal_key[0],
                        User.subject == challenge.principal_key[1],
                    )
                )
            ).scalar_one()
            connection = (
                await session.execute(
                    select(DatabaseConnectionRecord.id).where(
                        DatabaseConnectionRecord.connection_id == challenge.connection_id
                    )
                )
            ).scalar_one()
            session.add(
                ChallengeRecord(
                    id=uuid.UUID(challenge.challenge_id),
                    user_id=user_id,
                    connection_id=connection,
                    token_hash=challenge.token_hash,
                    status=challenge.status.value,
                    session_id=challenge.session_id,
                    expires_at=challenge.expires_at,
                    created_at=challenge.created_at,
                )
            )

    async def get(self, hashed: str) -> AccountLinkChallenge | None:
        async with self._sessions() as session:
            row = (
                await session.execute(self._query().where(ChallengeRecord.token_hash == hashed))
            ).one_or_none()
            return self._to_domain(*row) if row is not None else None

    async def get_by_id(self, challenge_id: uuid.UUID) -> AccountLinkChallenge | None:
        async with self._sessions() as session:
            row = (
                await session.execute(self._query().where(ChallengeRecord.id == challenge_id))
            ).one_or_none()
            return self._to_domain(*row) if row is not None else None

    async def update_atomically(
        self,
        hashed: str,
        transform: Callable[[AccountLinkChallenge | None], AccountLinkChallenge],
    ) -> AccountLinkChallenge:
        async with self._sessions.begin() as session:
            row = (
                await session.execute(
                    self._query()
                    .where(ChallengeRecord.token_hash == hashed)
                    .with_for_update(of=ChallengeRecord)
                )
            ).one_or_none()
            updated = transform(self._to_domain(*row) if row is not None else None)
            assert row is not None
            record: ChallengeRecord = row[0]
            record.status = updated.status.value
            record.consumed_at = updated.consumed_at
            return updated

    @staticmethod
    def _query() -> Select[ChallengeRecord, str, str, str]:
        return (
            select(
                ChallengeRecord,
                User.issuer,
                User.subject,
                DatabaseConnectionRecord.connection_id,
            )
            .join(User, User.id == ChallengeRecord.user_id)
            .join(
                DatabaseConnectionRecord,
                DatabaseConnectionRecord.id == ChallengeRecord.connection_id,
            )
        )

    @staticmethod
    def _to_domain(
        record: ChallengeRecord, issuer: str, subject: str, connection_id: str
    ) -> AccountLinkChallenge:
        return AccountLinkChallenge(
            challenge_id=str(record.id),
            token_hash=record.token_hash,
            principal_key=(issuer, subject),
            connection_id=connection_id,
            session_id=record.session_id,
            status=ChallengeStatus(record.status),
            expires_at=record.expires_at,
            created_at=record.created_at,
            consumed_at=record.consumed_at,
        )
