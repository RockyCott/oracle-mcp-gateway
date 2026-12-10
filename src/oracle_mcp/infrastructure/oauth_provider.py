"""Durable OAuth 2.1 authorization server used by direct Oracle authentication."""

from __future__ import annotations

import json
import secrets
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import structlog
from fastmcp.server.auth import AccessToken, OAuthProvider
from mcp.server.auth.provider import (
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.infrastructure.encryption import CredentialCipher, EncryptedValue
from oracle_mcp.infrastructure.postgres.models import (
    OAuthClientRecord,
    OAuthGrant,
    OAuthTokenRecord,
    User,
)
from oracle_mcp.infrastructure.postgres.repositories import (
    LoginTransactionRepository,
    token_hash,
)

logger = structlog.get_logger(__name__)
_MAX_CLIENTS_PER_DAY = 500
_CODE_TTL = timedelta(minutes=5)


@dataclass(frozen=True, slots=True)
class PendingAuthorization:
    client_id: str
    client_name: str
    params: AuthorizationParams


@dataclass(frozen=True, slots=True)
class OAuthSessionView:
    family_id: str
    client_name: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None


class PostgresOAuthProvider(OAuthProvider):
    """Stores only hashes of codes and tokens; state survives restarts and workers.

    Refresh tokens rotate on every use. Replaying a consumed code or refresh token
    revokes its whole family and the Oracle credentials bound to that session.
    """

    def __init__(
        self,
        settings: Settings,
        sessions: async_sessionmaker[AsyncSession],
        transactions: LoginTransactionRepository,
        scopes: list[str],
    ) -> None:
        super().__init__(
            base_url=settings.base_url,
            resource_base_url=settings.base_url,
            issuer_url=settings.base_url,
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=scopes,
                default_scopes=scopes,
            ),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=settings.oidc_required_scopes,
        )
        self._scopes = scopes
        self._settings = settings
        self._sessions = sessions
        self._transactions = transactions
        self._resource = f"{settings.base_url}/mcp"
        self._revocation_listener: Any = None

    def get_challenge_scopes(self, required_scopes: list[str] | None = None) -> list[str]:
        """Offer the optional change scope up front; roles still limit its use."""
        return list(self._scopes)

    def on_session_revoked(self, listener: Any) -> None:
        """Register the credential cleanup invoked with a revoked session identifier."""
        self._revocation_listener = listener

    def _cipher(self) -> CredentialCipher:
        return CredentialCipher(self._settings.resolve_secret("encryption_keys"))

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        async with self._sessions() as session:
            record = await session.get(OAuthClientRecord, client_id)
        if record is None or record.disabled_at is not None:
            return None
        metadata = dict(record.client_metadata)
        encrypted = metadata.pop("encrypted_client_secret", None)
        if encrypted is not None:
            metadata["client_secret"] = self._cipher().decrypt(
                EncryptedValue(encrypted["key_id"], encrypted["ciphertext"])
            )
        return OAuthClientInformationFull.model_validate(metadata)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if client_info.client_id is None:
            raise ValueError("client_id is required for client registration")
        for uri in client_info.redirect_uris or []:
            if not _safe_redirect(uri):
                raise ValueError("redirect_uris must use HTTPS or a loopback address")
        metadata = client_info.model_dump(mode="json", exclude_none=True)
        secret = metadata.pop("client_secret", None)
        if secret is not None:
            encrypted = self._cipher().encrypt(secret)
            metadata["encrypted_client_secret"] = {
                "key_id": encrypted.key_id,
                "ciphertext": encrypted.ciphertext,
            }
        since = datetime.now(UTC) - timedelta(days=1)
        async with self._sessions.begin() as session:
            recent = (
                await session.execute(
                    select(func.count(OAuthClientRecord.client_id)).where(
                        OAuthClientRecord.created_at >= since
                    )
                )
            ).scalar_one()
            if recent >= _MAX_CLIENTS_PER_DAY:
                raise ValueError("The daily dynamic registration quota is exhausted")
            await session.execute(
                insert(OAuthClientRecord)
                .values(
                    client_id=client_info.client_id,
                    client_metadata=metadata,
                    client_secret_hash=token_hash(secret) if secret else None,
                )
                .on_conflict_do_nothing()
            )

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        if client.client_id is None:
            raise AuthorizeError("unauthorized_client", "The OAuth client is not registered.")
        if params.resource is not None and params.resource.rstrip("/") != self._resource:
            raise AuthorizeError("invalid_request", "The requested resource is not this server.")
        pending = {
            "client_id": client.client_id,
            "client_name": client.client_name or client.client_id,
            "params": params.model_dump(mode="json"),
        }
        transaction = secrets.token_urlsafe(32)
        await self._transactions.add(transaction, "oauth", _dump(pending), ttl_seconds=600)
        return f"{self._settings.base_url}/auth/oracle/login?{urlencode({'tx': transaction})}"

    async def pending(self, transaction: str) -> PendingAuthorization | None:
        stored = await self._transactions.peek(transaction, "oauth")
        return _load_pending(stored.payload) if stored is not None else None

    async def complete_authorization(
        self,
        transaction: str,
        principal: Principal,
        user_id: uuid.UUID,
        *,
        refresh_ttl_seconds: int | None = None,
        before_grant: Callable[[], Awaitable[None]] | None = None,
    ) -> str | None:
        stored = await self._transactions.consume(transaction, "oauth")
        if stored is None:
            return None
        if before_grant is not None:
            await before_grant()
        pending = _load_pending(stored.payload)
        params = pending.params
        code = secrets.token_urlsafe(32)
        scopes = params.scopes or list(self.required_scopes)
        async with self._sessions.begin() as session:
            session.add(
                OAuthGrant(
                    client_id=pending.client_id,
                    user_id=user_id,
                    code_hash=token_hash(code),
                    redirect_uri=str(params.redirect_uri),
                    redirect_uri_explicit=params.redirect_uri_provided_explicitly,
                    code_challenge=params.code_challenge,
                    scopes=scopes,
                    resource=params.resource or self._resource,
                    family_id=uuid.uuid4(),
                    refresh_ttl_seconds=refresh_ttl_seconds,
                    principal=principal.to_payload(),
                    expires_at=datetime.now(UTC) + _CODE_TTL,
                )
            )
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        async with self._sessions() as session:
            grant = (
                await session.execute(
                    select(OAuthGrant).where(
                        OAuthGrant.code_hash == token_hash(authorization_code),
                        OAuthGrant.client_id == client.client_id,
                    )
                )
            ).scalar_one_or_none()
        if grant is None or grant.revoked_at is not None:
            return None
        if grant.consumed_at is not None:
            await self._revoke_family(grant.family_id, "authorization_code_replay")
            return None
        if grant.expires_at <= datetime.now(UTC):
            return None
        return AuthorizationCode(
            code=authorization_code,
            client_id=grant.client_id,
            redirect_uri=AnyUrl(grant.redirect_uri),
            redirect_uri_provided_explicitly=grant.redirect_uri_explicit,
            scopes=list(grant.scopes),
            expires_at=grant.expires_at.timestamp(),
            code_challenge=grant.code_challenge,
            resource=grant.resource,
            subject=str(grant.principal.get("external_subject")),
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            # One conditional UPDATE decides the winner among concurrent exchanges.
            grant = (
                await session.execute(
                    update(OAuthGrant)
                    .where(
                        OAuthGrant.code_hash == token_hash(authorization_code.code),
                        OAuthGrant.client_id == client.client_id,
                        OAuthGrant.consumed_at.is_(None),
                        OAuthGrant.revoked_at.is_(None),
                        OAuthGrant.expires_at > now,
                    )
                    .values(consumed_at=now)
                    .returning(OAuthGrant)
                )
            ).scalar_one_or_none()
            if grant is None:
                raise TokenError("invalid_grant", "The authorization code is no longer valid.")
            assert grant.family_id is not None
            caps = [
                ttl
                for ttl in (grant.refresh_ttl_seconds, self._settings.oauth_refresh_token_ttl)
                if ttl is not None
            ]
            return self._issue(
                session,
                client_id=grant.client_id,
                user_id=grant.user_id,
                family_id=grant.family_id,
                principal=grant.principal,
                scopes=list(grant.scopes),
                granted_scopes=list(grant.scopes),
                resource=grant.resource,
                refresh_expires_at=now + timedelta(seconds=min(caps)) if caps else None,
            )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        record = await self._record(refresh_token, "refresh")
        if record is None or record.client_id != client.client_id:
            return None
        if record.consumed_at is not None:
            await self._revoke_family(record.family_id, "refresh_token_reuse")
            return None
        if record.revoked_at is not None or (
            record.expires_at is not None and record.expires_at <= datetime.now(UTC)
        ):
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=record.client_id,
            scopes=list(record.scopes),
            expires_at=int(record.expires_at.timestamp()) if record.expires_at else None,
            resource=record.resource,
            subject=str(record.principal.get("external_subject")),
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        if not set(scopes) <= set(refresh_token.scopes):
            raise TokenError("invalid_scope", "Requested scopes exceed the original grant.")
        candidate = await self._record(refresh_token.token, "refresh")
        if (
            candidate is None
            or candidate.family_id is None
            or candidate.client_id != client.client_id
        ):
            raise TokenError("invalid_grant", "The refresh token is no longer valid.")
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            # Use the same family lock order as revocation so a rotation cannot
            # issue an active token after the family has been revoked.
            await session.execute(
                select(OAuthGrant.id)
                .where(OAuthGrant.family_id == candidate.family_id)
                .with_for_update()
            )
            record = (
                await session.execute(
                    update(OAuthTokenRecord)
                    .where(
                        OAuthTokenRecord.token_hash == token_hash(refresh_token.token),
                        OAuthTokenRecord.token_type == "refresh",  # noqa: S105
                        OAuthTokenRecord.client_id == client.client_id,
                        OAuthTokenRecord.consumed_at.is_(None),
                        OAuthTokenRecord.revoked_at.is_(None),
                        or_(
                            OAuthTokenRecord.expires_at.is_(None), OAuthTokenRecord.expires_at > now
                        ),
                    )
                    .values(consumed_at=now, last_used_at=now)
                    .returning(OAuthTokenRecord)
                )
            ).scalar_one_or_none()
            if record is None or record.family_id is None:
                raise TokenError("invalid_grant", "The refresh token is no longer valid.")
            user = await session.get(User, record.user_id)
            if user is None or user.disabled_at is not None:
                raise TokenError("invalid_grant", "The account is disabled.")
            # Rotation also retires the access token issued with this refresh token.
            await session.execute(
                update(OAuthTokenRecord)
                .where(
                    OAuthTokenRecord.family_id == record.family_id,
                    OAuthTokenRecord.token_type == "access",  # noqa: S105
                    OAuthTokenRecord.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
            return self._issue(
                session,
                client_id=record.client_id,
                user_id=record.user_id,
                family_id=record.family_id,
                principal=record.principal,
                scopes=scopes or list(record.scopes),
                granted_scopes=list(record.scopes),
                resource=record.resource,
                # Rotation never extends the absolute lifetime of the session.
                refresh_expires_at=record.expires_at,
            )

    async def load_access_token(self, token: str) -> AccessToken | None:
        record = await self._record(token, "access")
        now = datetime.now(UTC)
        if (
            record is None
            or record.revoked_at is not None
            or (record.expires_at is not None and record.expires_at <= now)
            or (record.resource is not None and record.resource.rstrip("/") != self._resource)
        ):
            return None
        if record.last_used_at is None or record.last_used_at < now - timedelta(minutes=1):
            async with self._sessions.begin() as session:
                await session.execute(
                    update(OAuthTokenRecord)
                    .where(OAuthTokenRecord.id == record.id)
                    .values(last_used_at=now)
                )
        principal = Principal.from_payload(record.principal)
        return AccessToken(
            token=token,
            client_id=record.client_id,
            scopes=list(record.scopes),
            expires_at=int(record.expires_at.timestamp()) if record.expires_at else None,
            resource=record.resource,
            subject=principal.external_subject,
            claims={
                "iss": principal.authority,
                "sub": principal.external_subject,
                "principal_id": str(principal.internal_id),
                "display_name": principal.display_name,
                "roles": sorted(principal.roles),
                "auth_time": int((principal.authenticated_at or now).timestamp()),
                "sid": principal.session_id,
            },
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        kind = "refresh" if isinstance(token, RefreshToken) else "access"
        record = await self._record(token.token, kind)
        if record is not None:
            await self._revoke_family(record.family_id, "client_revocation")

    async def sessions_for_user(self, user_id: uuid.UUID) -> list[OAuthSessionView]:
        now = datetime.now(UTC)
        async with self._sessions() as session:
            rows = (
                await session.execute(
                    select(OAuthTokenRecord, OAuthClientRecord)
                    .join(
                        OAuthClientRecord,
                        OAuthClientRecord.client_id == OAuthTokenRecord.client_id,
                    )
                    .where(
                        OAuthTokenRecord.user_id == user_id,
                        OAuthTokenRecord.token_type == "refresh",  # noqa: S105
                        OAuthTokenRecord.revoked_at.is_(None),
                        OAuthTokenRecord.consumed_at.is_(None),
                        or_(
                            OAuthTokenRecord.expires_at.is_(None), OAuthTokenRecord.expires_at > now
                        ),
                    )
                    .order_by(OAuthTokenRecord.created_at.desc())
                )
            ).all()
            used = dict(
                (
                    await session.execute(
                        select(
                            OAuthTokenRecord.family_id,
                            func.max(OAuthTokenRecord.last_used_at),
                        )
                        .where(OAuthTokenRecord.user_id == user_id)
                        .group_by(OAuthTokenRecord.family_id)
                    )
                ).all()
            )
        return [
            OAuthSessionView(
                family_id=str(token.family_id),
                client_name=str(client.client_metadata.get("client_name", client.client_id)),
                created_at=token.created_at,
                expires_at=token.expires_at,
                last_used_at=used.get(token.family_id),
            )
            for token, client in rows
        ]

    async def revoke_user_session(self, user_id: uuid.UUID, family_id: uuid.UUID) -> bool:
        async with self._sessions() as session:
            owned = (
                await session.execute(
                    select(OAuthTokenRecord.id)
                    .where(
                        OAuthTokenRecord.family_id == family_id,
                        OAuthTokenRecord.user_id == user_id,
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
        if owned is None:
            return False
        await self._revoke_family(family_id, "user_revocation")
        return True

    async def revoke_all_for_user(self, user_id: uuid.UUID) -> None:
        async with self._sessions() as session:
            families = (
                await session.execute(
                    select(OAuthTokenRecord.family_id)
                    .where(
                        OAuthTokenRecord.user_id == user_id,
                        OAuthTokenRecord.revoked_at.is_(None),
                    )
                    .distinct()
                )
            ).scalars()
        for family in list(families):
            await self._revoke_family(family, "administrative_revocation")

    async def _record(self, token: str, kind: str) -> OAuthTokenRecord | None:
        async with self._sessions() as session:
            return (
                await session.execute(
                    select(OAuthTokenRecord)
                    .join(User, User.id == OAuthTokenRecord.user_id)
                    .where(
                        OAuthTokenRecord.token_hash == token_hash(token),
                        OAuthTokenRecord.token_type == kind,
                        User.disabled_at.is_(None),
                    )
                )
            ).scalar_one_or_none()

    async def _revoke_family(self, family_id: uuid.UUID | None, reason: str) -> None:
        if family_id is None:
            return
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            grant = (
                (
                    await session.execute(
                        update(OAuthGrant)
                        .where(OAuthGrant.family_id == family_id)
                        .values(revoked_at=now)
                        .returning(OAuthGrant)
                    )
                )
                .scalars()
                .first()
            )
            await session.execute(
                update(OAuthTokenRecord)
                .where(
                    OAuthTokenRecord.family_id == family_id,
                    OAuthTokenRecord.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
        logger.warning("oauth_session_revoked", reason=reason)
        if grant is not None and self._revocation_listener is not None:
            session_id = grant.principal.get("session_id")
            if session_id:
                await self._revocation_listener(session_id, reason)

    def _issue(
        self,
        session: AsyncSession,
        *,
        client_id: str,
        user_id: uuid.UUID,
        family_id: uuid.UUID,
        principal: dict[str, Any],
        scopes: list[str],
        granted_scopes: list[str],
        resource: str | None,
        refresh_expires_at: datetime | None,
    ) -> OAuthToken:
        now = datetime.now(UTC)
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        access_expires_at = now + timedelta(seconds=self._settings.oauth_access_token_ttl)
        if refresh_expires_at is not None:
            access_expires_at = min(access_expires_at, refresh_expires_at)
        for value, kind, token_scopes, expires_at in (
            (access, "access", scopes, access_expires_at),
            (refresh, "refresh", granted_scopes, refresh_expires_at),
        ):
            session.add(
                OAuthTokenRecord(
                    client_id=client_id,
                    user_id=user_id,
                    token_hash=token_hash(value),
                    token_type=kind,
                    scopes=token_scopes,
                    resource=resource,
                    family_id=family_id,
                    principal=principal,
                    expires_at=expires_at,
                )
            )
        return OAuthToken(
            access_token=access,
            token_type="Bearer",  # noqa: S106
            expires_in=max(1, int((access_expires_at - now).total_seconds())),
            refresh_token=refresh,
            scope=" ".join(scopes),
        )


def oracle_login_principal(
    *,
    public_base_url: str,
    connection_id: str,
    oracle_username: str,
    roles: frozenset[str],
    scopes: frozenset[str],
    scope_limited: bool = True,
) -> Principal:
    authority = f"{public_base_url.rstrip('/')}/oracle/{connection_id}"
    normalized_username = oracle_username.strip().upper()
    principal_id = uuid.uuid5(uuid.NAMESPACE_URL, f"{authority}|{normalized_username}")
    return Principal(
        internal_id=principal_id,
        provider=AuthenticationProvider.ORACLE,
        external_subject=str(principal_id),
        authority=authority,
        display_name=normalized_username,
        roles=roles,
        scopes=scopes,
        authenticated_at=datetime.now(UTC),
        session_id=secrets.token_urlsafe(24),
        scope_limited=scope_limited,
    )


def _safe_redirect(uri: AnyUrl) -> bool:
    if uri.fragment:
        return False
    if uri.scheme == "https":
        return True
    if uri.scheme == "http":
        return uri.host in {"127.0.0.1", "localhost", "[::1]", "::1"}
    # Private-use schemes (RFC 8252) must be reverse-domain style to be accepted.
    return "." in uri.scheme


def _dump(value: dict[str, Any]) -> str:
    return json.dumps(value, separators=(",", ":"))


def _load_pending(payload: str) -> PendingAuthorization:
    data = json.loads(payload)
    return PendingAuthorization(
        client_id=data["client_id"],
        client_name=data["client_name"],
        params=AuthorizationParams.model_validate(data["params"]),
    )
