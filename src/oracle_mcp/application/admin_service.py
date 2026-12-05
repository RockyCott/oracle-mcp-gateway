from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.application.authorization import (
    ASSIGNABLE_ROLES,
    AuthorizationService,
    Capability,
)
from oracle_mcp.application.operations import append_required
from oracle_mcp.domain.errors import OracleMCPError, ValidationError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.postgres.models import RoleAssignment, User
from oracle_mcp.infrastructure.postgres.repositories import AuditRecord, AuditRepository


@dataclass(frozen=True, slots=True)
class UserView:
    user: User
    roles: list[str]


class AdminService:
    """User and role administration. Secrets are never readable here."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        authorization: AuthorizationService,
        audit: AuditRepository,
    ) -> None:
        self._sessions = sessions
        self._authorization = authorization
        self._audit = audit

    async def users(self, actor: Principal, query: str | None, *, limit: int) -> list[UserView]:
        self._authorization.require_global(actor, Capability.USER_MANAGE)
        statement = select(User).order_by(User.last_seen_at.desc().nulls_last()).limit(limit)
        if query:
            pattern = f"%{query.replace('%', '')}%"
            statement = statement.where(
                or_(User.display_name.ilike(pattern), User.subject == query)
            )
        async with self._sessions() as session:
            users = list((await session.execute(statement)).scalars())
            assignments = (
                await session.execute(
                    select(RoleAssignment.user_id, RoleAssignment.role).where(
                        RoleAssignment.user_id.in_([user.id for user in users])
                    )
                )
            ).all()
        roles: dict[uuid.UUID, list[str]] = {}
        for user_id, role in assignments:
            roles.setdefault(user_id, []).append(role)
        return [UserView(user, sorted(roles.get(user.id, []))) for user in users]

    async def set_roles(
        self, actor: Principal, actor_id: uuid.UUID, user_id: uuid.UUID, roles: set[str]
    ) -> None:
        self._authorization.require_global(actor, Capability.USER_MANAGE)
        if not roles <= set(ASSIGNABLE_ROLES):
            raise ValidationError("Unknown role.")
        if actor_id == user_id:
            # Prevents self-escalation, for example granting oneself approver rights.
            raise OracleMCPError(
                "OPERATION_FORBIDDEN", "Administrators cannot change their own roles.", 403
            )
        async with self._sessions.begin() as session:
            current = list(
                (
                    await session.execute(
                        select(RoleAssignment).where(RoleAssignment.user_id == user_id)
                    )
                ).scalars()
            )
            before = sorted(item.role for item in current)
            for item in current:
                if item.role not in roles:
                    await session.delete(item)
            for role in sorted(roles - set(before)):
                await session.execute(
                    insert(RoleAssignment)
                    .values(id=uuid.uuid4(), user_id=user_id, role=role, granted_by=actor_id)
                    .on_conflict_do_nothing()
                )
        await self._record(
            actor,
            "admin.roles_changed",
            {"user_id": str(user_id), "before": before, "after": sorted(roles)},
        )

    async def set_enabled(
        self, actor: Principal, actor_id: uuid.UUID, user_id: uuid.UUID, *, enabled: bool
    ) -> None:
        self._authorization.require_global(actor, Capability.USER_MANAGE)
        if actor_id == user_id:
            raise OracleMCPError(
                "OPERATION_FORBIDDEN", "Administrators cannot disable themselves.", 403
            )
        async with self._sessions.begin() as session:
            user = await session.get(User, user_id, with_for_update=True)
            if user is None:
                raise OracleMCPError("USER_NOT_FOUND", "The user was not found.", 404)
            user.disabled_at = None if enabled else datetime.now(UTC)
        await self._record(
            actor,
            "admin.user_enabled" if enabled else "admin.user_disabled",
            {"user_id": str(user_id)},
        )

    async def _record(self, actor: Principal, event: str, details: dict[str, Any]) -> None:
        await append_required(
            self._audit,
            AuditRecord(
                event_type=event,
                outcome="succeeded",
                correlation_id=uuid.uuid4(),
                principal=actor,
                details=details,
            ),
        )
