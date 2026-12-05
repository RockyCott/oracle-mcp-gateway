from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.domain.errors import OracleMCPError, ValidationError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.postgres.models import (
    AuditEvent,
    ClientAccess,
    DatabaseConnectionRecord,
)


@dataclass(frozen=True, slots=True)
class ClientAccessView:
    id: uuid.UUID
    client_id: str
    connection_id: str
    label: str | None
    created_at: datetime
    last_seen_at: datetime


class ClientAccessService:
    """Group observed MCP use without changing token or Oracle credential lifecycles."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def observe(self, principal: Principal, user_id: uuid.UUID, connection_id: str) -> None:
        client_id = principal.client_id
        if not principal.scope_limited or not client_id or len(client_id) > 255:
            raise OracleMCPError(
                "AUTHENTICATION_REQUIRED", "A verified OAuth client is required.", 401
            )
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            target_id = (
                await session.execute(
                    select(DatabaseConnectionRecord.id).where(
                        DatabaseConnectionRecord.connection_id == connection_id
                    )
                )
            ).scalar_one()
            await session.execute(
                insert(ClientAccess)
                .values(
                    id=uuid.uuid4(), user_id=user_id, client_id=client_id,
                    connection_id=target_id, last_seen_at=now,
                )
                .on_conflict_do_update(
                    constraint="uq_client_access", set_={"last_seen_at": now}
                )
            )  # fmt: skip

    async def list_for_user(self, user_id: uuid.UUID) -> list[ClientAccessView]:
        async with self._sessions() as session:
            rows = (
                await session.execute(
                    select(ClientAccess, DatabaseConnectionRecord.connection_id)
                    .join(DatabaseConnectionRecord)
                    .where(ClientAccess.user_id == user_id)
                    .order_by(ClientAccess.last_seen_at.desc())
                )
            ).all()
        return [
            ClientAccessView(
                record.id, record.client_id, connection_id, record.label,
                record.created_at, record.last_seen_at,
            )
            for record, connection_id in rows
        ]  # fmt: skip

    async def rename(
        self, actor: Principal, user_id: uuid.UUID, access_id: uuid.UUID, label: str
    ) -> None:
        label = label.strip()
        if not 1 <= len(label) <= 80 or any(ord(char) < 32 for char in label):
            raise ValidationError("The client label must contain 1 to 80 printable characters.")
        try:
            async with self._sessions.begin() as session:
                record = (
                    await session.execute(
                        select(ClientAccess)
                        .where(ClientAccess.id == access_id, ClientAccess.user_id == user_id)
                        .with_for_update()
                    )
                ).scalar_one_or_none()
                if record is None:
                    raise OracleMCPError("CLIENT_ACCESS_NOT_FOUND", "Client access not found.", 404)
                record.label = label
                # The label and mandatory audit commit together, or neither does.
                session.add(
                    AuditEvent(
                        issuer=actor.authority,
                        subject=actor.external_subject,
                        auth_provider=actor.provider.value,
                        display_name=actor.display_name,
                        event_type="client.label_changed",
                        outcome="succeeded",
                        correlation_id=uuid.uuid4(),
                        details={"access_id": str(access_id)},
                    )
                )
        except SQLAlchemyError as exc:
            raise OracleMCPError(
                "AUDIT_PERSISTENCE_FAILED", "The client label could not be saved and audited.", 503
            ) from exc
