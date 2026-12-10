from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.postgres.models import WebSession
from oracle_mcp.infrastructure.postgres.repositories import token_hash


@dataclass(frozen=True, slots=True)
class BrowserSession:
    id: uuid.UUID
    user_id: uuid.UUID
    principal: Principal
    csrf: str
    created_at: datetime
    expires_at: datetime | None
    last_seen_at: datetime
    user_agent: str | None


class WebSessionService:
    """Opaque server-side browser sessions; never interchangeable with MCP tokens."""

    def __init__(self, settings: Settings, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._settings = settings
        self._sessions = sessions

    async def create(
        self,
        principal: Principal,
        user_id: uuid.UUID,
        user_agent: str | None,
        *,
        ttl_seconds: int | None = None,
    ) -> str:
        """Always mints a new identifier, which prevents session fixation."""
        token = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        caps = [ttl for ttl in (ttl_seconds, self._settings.web_session_ttl) if ttl is not None]
        async with self._sessions.begin() as session:
            session.add(
                WebSession(
                    user_id=user_id,
                    token_hash=token_hash(token),
                    csrf_hash=token_hash(self.csrf(token)),
                    principal=principal.to_payload(),
                    user_agent=(user_agent or "")[:255] or None,
                    created_at=now,
                    last_seen_at=now,
                    expires_at=now + timedelta(seconds=min(caps)) if caps else None,
                )
            )
        return token

    async def load(self, token: str | None) -> BrowserSession | None:
        if not token or len(token) > 128:
            return None
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            record = (
                await session.execute(
                    select(WebSession).where(
                        WebSession.token_hash == token_hash(token),
                        *self._active(now),
                    )
                )
            ).scalar_one_or_none()
            if record is None:
                return None
            if record.last_seen_at < now - timedelta(seconds=30):
                record.last_seen_at = now
            return self._view(record, self.csrf(token))

    async def list_active(self, user_id: uuid.UUID) -> list[BrowserSession]:
        now = datetime.now(UTC)
        async with self._sessions() as session:
            records = (
                await session.execute(
                    select(WebSession)
                    .where(
                        WebSession.user_id == user_id,
                        *self._active(now),
                    )
                    .order_by(WebSession.created_at.desc())
                )
            ).scalars()
            return [self._view(record, "") for record in records]

    def _active(self, now: datetime) -> list[ColumnElement[bool]]:
        conditions = [
            WebSession.revoked_at.is_(None),
            or_(WebSession.expires_at.is_(None), WebSession.expires_at > now),
        ]
        if self._settings.web_session_idle_ttl is not None:
            idle_limit = now - timedelta(seconds=self._settings.web_session_idle_ttl)
            conditions.append(WebSession.last_seen_at > idle_limit)
        return conditions

    async def revoke(self, user_id: uuid.UUID, session_id: uuid.UUID) -> bool:
        async with self._sessions.begin() as session:
            revoked = (
                await session.execute(
                    update(WebSession)
                    .where(
                        WebSession.id == session_id,
                        WebSession.user_id == user_id,
                        WebSession.revoked_at.is_(None),
                    )
                    .values(revoked_at=datetime.now(UTC))
                    .returning(WebSession.id)
                )
            ).scalar_one_or_none()
        return revoked is not None

    async def revoke_all(self, user_id: uuid.UUID, *, keep: uuid.UUID | None = None) -> int:
        statement = update(WebSession).where(
            WebSession.user_id == user_id, WebSession.revoked_at.is_(None)
        )
        if keep is not None:
            statement = statement.where(WebSession.id != keep)
        async with self._sessions.begin() as session:
            rows = (
                await session.execute(
                    statement.values(revoked_at=datetime.now(UTC)).returning(WebSession.id)
                )
            ).scalars()
            return len(list(rows))

    def csrf(self, token: str) -> str:
        secret = self._settings.resolve_secret("web_session_secret").encode("utf-8")
        return hmac.new(secret, f"csrf|{token}".encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _view(record: WebSession, csrf: str) -> BrowserSession:
        return BrowserSession(
            id=record.id,
            user_id=record.user_id,
            principal=Principal.from_payload(record.principal),
            csrf=csrf,
            created_at=record.created_at,
            expires_at=record.expires_at,
            last_seen_at=record.last_seen_at,
            user_agent=record.user_agent,
        )
