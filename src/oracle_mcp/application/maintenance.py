from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.config.settings import Settings
from oracle_mcp.infrastructure.encryption import CredentialCipher, EncryptedValue
from oracle_mcp.infrastructure.postgres.models import (
    AccountLinkChallenge,
    AuditEvent,
    CredentialBinding,
    DatabaseConnectionRecord,
    LoginTransaction,
    OAuthClientRecord,
    OAuthGrant,
    OAuthTokenRecord,
    ThrottleCounter,
    WebSession,
)


@dataclass(frozen=True, slots=True)
class CleanupReport:
    removed: dict[str, int]


async def cleanup_expired(
    settings: Settings, sessions: async_sessionmaker[AsyncSession], *, purge_audit: bool = False
) -> CleanupReport:
    """Delete state that can no longer authorize anything.

    Consumed grants and refresh tokens stay until they expire because replay
    detection needs them.
    """
    now = datetime.now(UTC)
    grace = now - timedelta(days=1)
    statements = {
        "login_transactions": delete(LoginTransaction).where(LoginTransaction.expires_at < grace),
        "account_link_challenges": delete(AccountLinkChallenge).where(
            AccountLinkChallenge.expires_at < now - timedelta(days=30)
        ),
        "web_sessions": delete(WebSession).where(
            or_(WebSession.expires_at < grace, WebSession.revoked_at < grace)
        ),
        "oauth_grants": delete(OAuthGrant).where(OAuthGrant.expires_at < now - timedelta(days=30)),
        "oauth_tokens": delete(OAuthTokenRecord).where(OAuthTokenRecord.expires_at < grace),
        "throttle_counters": delete(ThrottleCounter).where(
            ThrottleCounter.window_started_at < grace
        ),
    }
    removed: dict[str, int] = {}
    async with sessions.begin() as session:
        for name, statement in statements.items():
            result = await session.execute(statement)
            removed[name] = int(getattr(result, "rowcount", 0) or 0)
        if purge_audit:
            # The trigger only admits deletions inside this explicitly marked transaction.
            await session.execute(text("SET LOCAL oracle_mcp.audit_retention = 'on'"))
            result = await session.execute(
                delete(AuditEvent).where(
                    AuditEvent.created_at < now - timedelta(days=settings.audit_retention_days)
                )
            )
            removed["audit_events"] = int(getattr(result, "rowcount", 0) or 0)
    return CleanupReport(removed)


async def rotate_encryption(
    sessions: async_sessionmaker[AsyncSession], cipher: CredentialCipher, *, dry_run: bool = False
) -> dict[str, int]:
    """Re-encrypt every stored secret with the first configured key, all or nothing.

    Credential versions do not change because the credential itself does not change.
    """
    current = cipher.current_id
    counts = {"credentials": 0, "connections": 0, "transactions": 0, "oauth_clients": 0}

    def rotated(key_id: str, ciphertext: str) -> EncryptedValue | None:
        if key_id == current:
            return None
        return cipher.rotate(EncryptedValue(key_id, ciphertext))

    async with sessions() as session, session.begin() as transaction:
        for binding in (
            await session.execute(select(CredentialBinding).with_for_update())
        ).scalars():
            value = rotated(binding.encryption_key_id, binding.encrypted_password.decode("ascii"))
            if value is not None:
                binding.encrypted_password = value.ciphertext.encode("ascii")
                binding.encryption_key_id = value.key_id
                counts["credentials"] += 1
        for record in (
            await session.execute(select(DatabaseConnectionRecord).with_for_update())
        ).scalars():
            value = rotated(record.config_key_id, record.encrypted_config.decode("ascii"))
            if value is not None:
                record.encrypted_config = value.ciphertext.encode("ascii")
                record.config_key_id = value.key_id
                counts["connections"] += 1
        for pending in (
            await session.execute(select(LoginTransaction).with_for_update())
        ).scalars():
            value = rotated(pending.payload_key_id, pending.encrypted_payload.decode("ascii"))
            if value is not None:
                pending.encrypted_payload = value.ciphertext.encode("ascii")
                pending.payload_key_id = value.key_id
                counts["transactions"] += 1
        for client in (
            await session.execute(select(OAuthClientRecord).with_for_update())
        ).scalars():
            secret = client.client_metadata.get("encrypted_client_secret")
            value = rotated(secret["key_id"], secret["ciphertext"]) if secret else None
            if value is not None:
                client.client_metadata = {
                    **client.client_metadata,
                    "encrypted_client_secret": {
                        "key_id": value.key_id,
                        "ciphertext": value.ciphertext,
                    },
                }
                counts["oauth_clients"] += 1
        if dry_run:
            await transaction.rollback()
    return counts
