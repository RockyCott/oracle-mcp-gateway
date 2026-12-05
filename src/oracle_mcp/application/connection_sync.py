from __future__ import annotations

import json
import uuid
from dataclasses import dataclass

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.credentials import CredentialState
from oracle_mcp.infrastructure.encryption import CredentialCipher
from oracle_mcp.infrastructure.postgres.models import CredentialBinding, DatabaseConnectionRecord


@dataclass(frozen=True, slots=True)
class SyncReport:
    created: tuple[str, ...]
    updated: tuple[str, ...]
    quarantined: tuple[str, ...]


class ConnectionSynchronizer:
    """Project the authoritative YAML registry into PostgreSQL deterministically.

    The file always wins. When a material descriptor changes, credentials that were
    validated against the previous target are quarantined instead of being replayed
    against a different database.
    """

    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], cipher: CredentialCipher
    ) -> None:
        self._sessions = sessions
        self._cipher = cipher

    async def synchronize(self, registry: ConnectionRegistry) -> SyncReport:
        created: list[str] = []
        updated: list[str] = []
        quarantined: list[str] = []
        async with self._sessions.begin() as session:
            for connection in registry.list_registered():
                record = (
                    await session.execute(
                        select(DatabaseConnectionRecord)
                        .where(DatabaseConnectionRecord.connection_id == connection.id)
                        .with_for_update()
                    )
                ).scalar_one_or_none()
                if record is None:
                    session.add(self._new_record(connection))
                    created.append(connection.id)
                    continue
                descriptor_changed = (
                    record.descriptor_fingerprint != connection.descriptor_fingerprint
                )
                changed = descriptor_changed or (
                    record.enabled,
                    record.display_name,
                    record.description,
                ) != (connection.enabled, connection.display_name, connection.description)
                if descriptor_changed and record.descriptor_fingerprint:
                    await session.execute(
                        update(CredentialBinding)
                        .where(
                            CredentialBinding.connection_id == record.id,
                            CredentialBinding.status == CredentialState.VALID.value,
                        )
                        .values(status=CredentialState.INVALID.value)
                    )
                    quarantined.append(connection.id)
                if changed:
                    encrypted = self._cipher.encrypt(_config_text(connection))
                    record.encrypted_config = encrypted.ciphertext.encode("ascii")
                    record.config_key_id = encrypted.key_id
                    record.display_name = connection.display_name
                    record.description = connection.description
                    record.environment = connection.environment.value
                    record.enabled = connection.enabled
                    record.version += 1
                    record.descriptor_fingerprint = connection.descriptor_fingerprint
                    updated.append(connection.id)
        return SyncReport(tuple(created), tuple(updated), tuple(quarantined))

    def _new_record(self, connection: DatabaseConnection) -> DatabaseConnectionRecord:
        encrypted = self._cipher.encrypt(_config_text(connection))
        return DatabaseConnectionRecord(
            id=uuid.uuid4(),
            connection_id=connection.id,
            display_name=connection.display_name,
            description=connection.description,
            environment=connection.environment.value,
            encrypted_config=encrypted.ciphertext.encode("ascii"),
            config_key_id=encrypted.key_id,
            enabled=connection.enabled,
            version=1,
            descriptor_fingerprint=connection.descriptor_fingerprint,
        )


def _config_text(connection: DatabaseConnection) -> str:
    return json.dumps(connection.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
