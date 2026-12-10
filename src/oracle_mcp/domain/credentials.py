from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from oracle_mcp.domain.connections import CredentialStrategy, DatabaseConnection, Environment
from oracle_mcp.domain.errors import AuthorizationError


class CredentialMode(StrEnum):
    AUTO = "auto"
    PERSONAL = "personal"
    SHARED_READONLY = "shared_readonly"


class CredentialState(StrEnum):
    MISSING = "missing"
    CONFIGURED = "configured"
    VALID = "valid"
    INVALID = "invalid"
    EXPIRED = "expired"
    REVOKED = "revoked"


class CredentialPersistence(StrEnum):
    SESSION = "session"
    PERSISTED = "persisted"
    UNTIL_REVOKED = "until_revoked"


@dataclass(frozen=True, slots=True)
class CredentialResolution:
    effective_mode: CredentialMode
    binding_id: str | None = None
    credential_version: int | None = None


def resolve_credential(
    connection: DatabaseConnection,
    requested_mode: CredentialMode,
    personal_state: CredentialState,
    *,
    binding_id: str | None = None,
    credential_version: int | None = None,
    shared_available: bool = False,
) -> CredentialResolution:
    """Implement deterministic resolution without credential fallback."""
    if requested_mode in {CredentialMode.AUTO, CredentialMode.PERSONAL}:
        if personal_state is CredentialState.REVOKED:
            raise AuthorizationError(
                "ORACLE_CREDENTIAL_REVOKED",
                "The linked Oracle credential was revoked and must be linked again.",
                connection_id=connection.id,
            )
        if personal_state in {CredentialState.INVALID, CredentialState.EXPIRED}:
            raise AuthorizationError(
                "ORACLE_CREDENTIAL_INVALID",
                "The linked Oracle credential must be reauthenticated.",
                connection_id=connection.id,
            )

    if requested_mode is CredentialMode.SHARED_READONLY:
        if (
            connection.environment is not Environment.PRODUCTION
            or connection.credential_strategy is not CredentialStrategy.PERSONAL_OR_SHARED_READONLY
            or not shared_available
        ):
            raise AuthorizationError(
                "CREDENTIAL_MODE_UNAVAILABLE",
                "Shared read-only access is unavailable for this connection.",
                connection_id=connection.id,
            )
        return CredentialResolution(CredentialMode.SHARED_READONLY)

    if personal_state is CredentialState.VALID:
        return CredentialResolution(
            CredentialMode.PERSONAL,
            binding_id=binding_id,
            credential_version=credential_version,
        )

    if (
        requested_mode is CredentialMode.AUTO
        and connection.environment is Environment.PRODUCTION
        and shared_available
        and connection.credential_strategy is CredentialStrategy.PERSONAL_OR_SHARED_READONLY
    ):
        return CredentialResolution(CredentialMode.SHARED_READONLY)

    # Without a usable shared account, linking a personal one is the only way forward.
    raise AuthorizationError(
        "ORACLE_ACCOUNT_LINK_REQUIRED",
        "Link your personal Oracle account to continue.",
        connection_id=connection.id,
    )
