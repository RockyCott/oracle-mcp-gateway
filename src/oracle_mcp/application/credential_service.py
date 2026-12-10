from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from pydantic import SecretStr
from sqlalchemy import Select, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.connections import CredentialStrategy, DatabaseConnection, Environment
from oracle_mcp.domain.credentials import (
    CredentialMode,
    CredentialPersistence,
    CredentialState,
    resolve_credential,
)
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.infrastructure.encryption import CredentialCipher, EncryptedValue
from oracle_mcp.infrastructure.oracle.manager import OracleCredential
from oracle_mcp.infrastructure.postgres.models import (
    CredentialBinding,
    DatabaseConnectionRecord,
    User,
)


@dataclass(frozen=True, slots=True)
class AccountStatus:
    connection_id: str
    status: CredentialState
    oracle_username: str | None
    persistence: CredentialPersistence | None
    binding_id: str | None
    validated_at: datetime | None
    last_used_at: datetime | None
    expires_at: datetime | None


class CredentialService:
    """Single authority for credential resolution and lifecycle."""

    def __init__(self, settings: Settings, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._settings = settings
        self._sessions = sessions
        self._local_credential = (
            OracleCredential(
                username=settings.resolve_secret("local_username").strip(),
                password=SecretStr(settings.resolve_secret("local_password")),
                mode=CredentialMode.PERSONAL,
                binding_id=None,
                version=1,
            )
            if settings.auth_provider is AuthenticationProvider.LOCAL
            and not settings.local_portal_enabled
            else None
        )
        self._local_invalid = False

    def reject_local_credential(self) -> None:
        self._local_invalid = True

    def cipher(self) -> CredentialCipher:
        encoded_keys = self._settings.resolve_secret("encryption_keys")
        try:
            return CredentialCipher(encoded_keys)
        except ValueError as exc:
            raise OracleMCPError(
                "CREDENTIAL_DECRYPTION_FAILED", "Credential encryption is not configured.", 503
            ) from exc

    def shared_available(self, connection: DatabaseConnection) -> bool:
        return (
            self._settings.auth_provider is not AuthenticationProvider.LOCAL
            and connection.environment is Environment.PRODUCTION
            and connection.credential_strategy is CredentialStrategy.PERSONAL_OR_SHARED_READONLY
            and self._settings.prod_shared_enabled
            and bool(self._settings.resolve_secret("prod_shared_username"))
            and bool(self._settings.resolve_secret("prod_shared_password"))
        )

    async def resolve(
        self,
        principal: Principal,
        connection: DatabaseConnection,
        requested_mode: CredentialMode,
    ) -> OracleCredential:
        if (
            principal.provider is AuthenticationProvider.LOCAL
            and self._local_credential is not None
        ):
            if (
                connection.id != self._settings.local_connection_id
                or requested_mode is CredentialMode.SHARED_READONLY
            ):
                raise OracleMCPError(
                    "CREDENTIAL_MODE_UNAVAILABLE", "Use the configured personal target.", 403
                )
            if self._local_invalid:
                raise OracleMCPError(
                    "ORACLE_LOCAL_CREDENTIAL_INVALID",
                    "Update the rejected local Oracle credential and restart the MCP.",
                    403,
                )
            return self._local_credential
        binding = await self._effective_binding(principal, connection.id)
        resolution = resolve_credential(
            connection,
            requested_mode,
            binding_state(binding, connection),
            binding_id=str(binding.id) if binding else None,
            credential_version=binding.credential_version if binding else None,
            shared_available=self.shared_available(connection),
        )
        if resolution.effective_mode is CredentialMode.SHARED_READONLY:
            return OracleCredential(
                username=self._settings.resolve_secret("prod_shared_username"),
                password=SecretStr(self._settings.resolve_secret("prod_shared_password")),
                mode=CredentialMode.SHARED_READONLY,
                binding_id=None,
                version=1,
            )
        if binding is None:
            raise OracleMCPError(
                "ORACLE_ACCOUNT_LINK_REQUIRED", "A personal Oracle account is required.", 403
            )
        return self._decrypt(binding)

    async def resolve_exact(
        self,
        principal: Principal,
        connection: DatabaseConnection,
        binding_id: uuid.UUID,
        version: int,
    ) -> OracleCredential:
        """Return precisely the approved credential version or fail closed."""
        async with self._sessions() as session:
            binding = await session.get(CredentialBinding, binding_id)
            owner = await session.get(User, binding.user_id) if binding is not None else None
        if (
            binding is None
            or owner is None
            or (owner.issuer, owner.subject) != principal.stable_key
            or binding.credential_version != version
            or binding.removed_at is not None
            or binding_state(binding, connection) is not CredentialState.VALID
            or (binding.session_id is not None and binding.session_id != principal.session_id)
        ):
            raise OracleMCPError(
                "EXECUTION_CONFLICT",
                "The Oracle credential changed after the request was prepared.",
                409,
            )
        return self._decrypt(binding)

    async def mark_invalid(self, binding_id: str, version: int) -> bool:
        """Stop replaying a rejected password so Oracle does not lock the account."""
        async with self._sessions.begin() as session:
            binding = await session.get(
                CredentialBinding, uuid.UUID(binding_id), with_for_update=True
            )
            if (
                binding is None
                or binding.credential_version != version
                or binding.status != CredentialState.VALID.value
            ):
                return False
            binding.status = CredentialState.INVALID.value
            return True

    async def mark_used(self, binding_id: str) -> None:
        async with self._sessions.begin() as session:
            binding = await session.get(CredentialBinding, uuid.UUID(binding_id))
            if binding is not None:
                binding.last_used_at = datetime.now(UTC)

    async def store(
        self,
        principal: Principal,
        user_id: uuid.UUID,
        connection: DatabaseConnection,
        oracle_username: str,
        password: str,
        persistence: CredentialPersistence,
        *,
        session_id: str | None,
        ttl_seconds: int | None = None,
    ) -> str:
        """Encrypt and store an Oracle credential that was already validated."""
        now = datetime.now(UTC)
        if (
            principal.provider is AuthenticationProvider.LOCAL
            and persistence is CredentialPersistence.SESSION
        ):
            raise OracleMCPError(
                "PERSISTENCE_FORBIDDEN", "Local clients require a saved Oracle account.", 403
            )
        if persistence is not CredentialPersistence.SESSION:
            if not self._settings.allow_persistent_credentials:
                raise OracleMCPError(
                    "PERSISTENCE_FORBIDDEN", "Persistent credentials are disabled by policy.", 403
                )
            bound_session = None
            if ttl_seconds is None and persistence is CredentialPersistence.PERSISTED:
                ttl_seconds = self._settings.persistent_credential_ttl
        else:
            if not session_id:
                raise OracleMCPError("AUTHENTICATION_REQUIRED", "A login session is required.", 401)
            bound_session = session_id
            ttl_seconds = ttl_seconds or self._settings.direct_login_credential_ttl
        expires_at = now + timedelta(seconds=ttl_seconds) if ttl_seconds is not None else None
        encrypted = self.cipher().encrypt(password)
        async with self._sessions.begin() as session:
            record = (
                await session.execute(
                    select(DatabaseConnectionRecord)
                    .where(DatabaseConnectionRecord.connection_id == connection.id)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if record is None or record.descriptor_fingerprint != connection.descriptor_fingerprint:
                raise OracleMCPError(
                    "CONNECTION_CONFIGURATION_CHANGED",
                    "The registered target changed and requires operator reconciliation.",
                    409,
                )
            condition = (
                CredentialBinding.session_id.is_(None)
                if bound_session is None
                else CredentialBinding.session_id == bound_session
            )
            binding = (
                await session.execute(
                    select(CredentialBinding)
                    .where(
                        CredentialBinding.user_id == user_id,
                        CredentialBinding.connection_id == record.id,
                        CredentialBinding.removed_at.is_(None),
                        condition,
                    )
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if binding is None:
                binding = CredentialBinding(
                    id=uuid.uuid4(),
                    user_id=user_id,
                    connection_id=record.id,
                    credential_version=0,
                    session_id=bound_session,
                )
                session.add(binding)
            binding.oracle_username = oracle_username.strip()
            binding.encrypted_password = encrypted.ciphertext.encode("ascii")
            binding.encryption_key_id = encrypted.key_id
            binding.credential_version += 1
            binding.persistence_mode = (
                CredentialPersistence.PERSISTED.value
                if bound_session is None
                else persistence.value
            )
            binding.status = CredentialState.VALID.value
            binding.validated_at = now
            binding.expires_at = expires_at
            binding.revoked_at = None
            binding.descriptor_fingerprint = connection.descriptor_fingerprint
            return str(binding.id)

    async def statuses(
        self, principal: Principal, connections: list[DatabaseConnection]
    ) -> list[AccountStatus]:
        if principal.provider is AuthenticationProvider.LOCAL and self._local_credential:
            return [
                AccountStatus(
                    connection.id,
                    CredentialState.INVALID if self._local_invalid else CredentialState.CONFIGURED,
                    self._local_credential.username,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                for connection in connections
                if connection.id == self._settings.local_connection_id
            ]
        result: list[AccountStatus] = []
        for connection in connections:
            binding = await self._effective_binding(principal, connection.id)
            result.append(_status(connection, binding))
        return result

    async def bindings_for_user(
        self, principal: Principal, connection: DatabaseConnection
    ) -> list[AccountStatus]:
        """Every live binding, including those owned by other sessions of the user."""
        async with self._sessions() as session:
            rows = (
                await session.execute(
                    self._owned(principal, connection.id).order_by(
                        CredentialBinding.created_at.desc()
                    )
                )
            ).scalars()
            now = datetime.now(UTC)
            return [
                _status(connection, binding)
                for binding in rows
                if not (
                    binding.session_id is not None
                    and binding.expires_at is not None
                    and binding.expires_at <= now
                )
            ]

    async def revoke(self, principal: Principal, binding_id: uuid.UUID) -> str:
        """Revoke and destroy the secret. The binding keeps blocking automatic fallback."""
        async with self._sessions.begin() as session:
            binding, connection_id = await self._owned_binding(session, principal, binding_id)
            self._revoke(binding)
            return connection_id

    async def remove(self, principal: Principal, binding_id: uuid.UUID) -> str:
        """Forget the personal account, allowing explicit shared access again."""
        async with self._sessions.begin() as session:
            binding, connection_id = await self._owned_binding(session, principal, binding_id)
            self._revoke(binding)
            binding.removed_at = datetime.now(UTC)
            return connection_id

    async def revoke_session(self, session_id: str) -> list[str]:
        async with self._sessions.begin() as session:
            bindings = list(
                (
                    await session.execute(
                        select(CredentialBinding)
                        .where(
                            CredentialBinding.session_id == session_id,
                            CredentialBinding.removed_at.is_(None),
                        )
                        .with_for_update()
                    )
                ).scalars()
            )
            for binding in bindings:
                self._revoke(binding)
                binding.removed_at = datetime.now(UTC)
            return [str(binding.id) for binding in bindings]

    async def admin_revoke_user(self, user_id: uuid.UUID) -> list[str]:
        async with self._sessions.begin() as session:
            bindings = list(
                (
                    await session.execute(
                        select(CredentialBinding)
                        .where(
                            CredentialBinding.user_id == user_id,
                            CredentialBinding.revoked_at.is_(None),
                        )
                        .with_for_update()
                    )
                ).scalars()
            )
            for binding in bindings:
                self._revoke(binding)
            return [str(binding.id) for binding in bindings]

    def _revoke(self, binding: CredentialBinding) -> None:
        binding.status = CredentialState.REVOKED.value
        binding.revoked_at = datetime.now(UTC)
        # Overwrite rather than retain: a revoked password must not be recoverable.
        wiped = self.cipher().encrypt("")
        binding.encrypted_password = wiped.ciphertext.encode("ascii")
        binding.encryption_key_id = wiped.key_id
        binding.credential_version += 1

    def _decrypt(self, binding: CredentialBinding) -> OracleCredential:
        password = self.cipher().decrypt(
            EncryptedValue(binding.encryption_key_id, binding.encrypted_password.decode("ascii"))
        )
        return OracleCredential(
            username=binding.oracle_username,
            password=SecretStr(password),
            mode=CredentialMode.PERSONAL,
            binding_id=str(binding.id),
            version=binding.credential_version,
        )

    async def _effective_binding(
        self, principal: Principal, connection_id: str
    ) -> CredentialBinding | None:
        """Prefer the binding of this exact session, then the persisted binding."""
        statement = self._owned(principal, connection_id).where(
            or_(
                CredentialBinding.session_id.is_(None),
                CredentialBinding.session_id == (principal.session_id or ""),
            )
        )
        now = datetime.now(UTC)
        async with self._sessions() as session:
            bindings = list((await session.execute(statement)).scalars())
        in_session = [item for item in bindings if item.session_id is not None]
        persisted = [item for item in bindings if item.session_id is None]
        live = [item for item in in_session if item.expires_at is None or item.expires_at > now]
        if live:
            return live[0]
        if persisted:
            return persisted[0]
        return in_session[0] if in_session else None

    @staticmethod
    def _owned(principal: Principal, connection_id: str) -> Select[CredentialBinding]:
        return (
            select(CredentialBinding)
            .join(User, User.id == CredentialBinding.user_id)
            .join(
                DatabaseConnectionRecord,
                DatabaseConnectionRecord.id == CredentialBinding.connection_id,
            )
            .where(
                User.issuer == principal.authority,
                User.subject == principal.external_subject,
                DatabaseConnectionRecord.connection_id == connection_id,
                CredentialBinding.removed_at.is_(None),
            )
        )

    @staticmethod
    async def _owned_binding(
        session: AsyncSession, principal: Principal, binding_id: uuid.UUID
    ) -> tuple[CredentialBinding, str]:
        row = (
            await session.execute(
                select(CredentialBinding, DatabaseConnectionRecord.connection_id)
                .join(User, User.id == CredentialBinding.user_id)
                .join(
                    DatabaseConnectionRecord,
                    DatabaseConnectionRecord.id == CredentialBinding.connection_id,
                )
                .where(
                    CredentialBinding.id == binding_id,
                    User.issuer == principal.authority,
                    User.subject == principal.external_subject,
                    CredentialBinding.removed_at.is_(None),
                )
                .with_for_update(of=CredentialBinding)
            )
        ).one_or_none()
        if row is None:
            raise OracleMCPError("CREDENTIAL_NOT_FOUND", "The account was not found.", 404)
        return row[0], row[1]


def binding_state(
    binding: CredentialBinding | None, connection: DatabaseConnection
) -> CredentialState:
    if binding is None:
        return CredentialState.MISSING
    if binding.revoked_at is not None:
        return CredentialState.REVOKED
    if binding.descriptor_fingerprint != connection.descriptor_fingerprint:
        return CredentialState.INVALID
    if binding.expires_at is not None and binding.expires_at <= datetime.now(UTC):
        return CredentialState.EXPIRED
    try:
        return CredentialState(binding.status)
    except ValueError:
        return CredentialState.INVALID


def _status(connection: DatabaseConnection, binding: CredentialBinding | None) -> AccountStatus:
    return AccountStatus(
        connection_id=connection.id,
        status=binding_state(binding, connection),
        oracle_username=binding.oracle_username if binding else None,
        persistence=CredentialPersistence(binding.persistence_mode) if binding else None,
        binding_id=str(binding.id) if binding else None,
        validated_at=binding.validated_at if binding else None,
        last_used_at=binding.last_used_at if binding else None,
        expires_at=binding.expires_at if binding else None,
    )
