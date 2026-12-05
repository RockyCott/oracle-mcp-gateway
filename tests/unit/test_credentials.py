import pytest

from oracle_mcp.domain.connections import CredentialStrategy, DatabaseConnection, Environment
from oracle_mcp.domain.credentials import CredentialMode, CredentialState, resolve_credential
from oracle_mcp.domain.errors import AuthorizationError


def connection(environment: Environment) -> DatabaseConnection:
    return DatabaseConnection(
        id="oracle-test-db",
        display_name="Test",
        environment=environment,
        host="oracle.invalid",
        service_name="TEST",
        credential_strategy=(
            CredentialStrategy.PERSONAL_OR_SHARED_READONLY
            if environment is Environment.PRODUCTION
            else CredentialStrategy.PERSONAL
        ),
        approval_required=environment is Environment.PRODUCTION,
    )


def test_development_auto_requires_personal_account() -> None:
    with pytest.raises(AuthorizationError, match="Link your personal") as error:
        resolve_credential(
            connection(Environment.DEVELOP), CredentialMode.AUTO, CredentialState.MISSING
        )
    assert error.value.code == "ORACLE_ACCOUNT_LINK_REQUIRED"


def test_production_auto_uses_shared_only_when_personal_is_missing() -> None:
    result = resolve_credential(
        connection(Environment.PRODUCTION),
        CredentialMode.AUTO,
        CredentialState.MISSING,
        shared_available=True,
    )
    assert result.effective_mode is CredentialMode.SHARED_READONLY


def test_invalid_personal_never_falls_back_to_shared() -> None:
    with pytest.raises(AuthorizationError) as error:
        resolve_credential(
            connection(Environment.PRODUCTION),
            CredentialMode.AUTO,
            CredentialState.INVALID,
            shared_available=True,
        )
    assert error.value.code == "ORACLE_CREDENTIAL_INVALID"


def test_shared_mode_is_denied_in_development() -> None:
    with pytest.raises(AuthorizationError) as error:
        resolve_credential(
            connection(Environment.DEVELOP),
            CredentialMode.SHARED_READONLY,
            CredentialState.MISSING,
            shared_available=True,
        )
    assert error.value.code == "CREDENTIAL_MODE_UNAVAILABLE"


def test_auto_asks_to_link_when_production_has_no_shared_account() -> None:
    with pytest.raises(AuthorizationError) as error:
        resolve_credential(
            connection(Environment.PRODUCTION),
            CredentialMode.AUTO,
            CredentialState.MISSING,
            shared_available=False,
        )
    assert error.value.code == "ORACLE_ACCOUNT_LINK_REQUIRED"
