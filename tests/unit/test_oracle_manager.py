from pydantic import SecretStr

from oracle_mcp.domain.connections import CredentialStrategy, DatabaseConnection, Environment
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.infrastructure.oracle.manager import OracleCredential, PoolKey


def test_personal_pool_keys_are_isolated_by_authenticated_identity() -> None:
    connection = DatabaseConnection(
        id="oracle-develop",
        display_name="Develop",
        environment=Environment.DEVELOP,
        host="oracle.invalid",
        service_name="TEST",
        credential_strategy=CredentialStrategy.PERSONAL,
    )
    credential = OracleCredential(
        username="same_name",
        password=SecretStr("not-real"),
        mode=CredentialMode.PERSONAL,
        binding_id="binding-1",
        version=1,
    )
    first = principal("one")
    second = principal("two")
    assert PoolKey.for_operation(first, connection, credential) != PoolKey.for_operation(
        second, connection, credential
    )


def test_shared_pool_keys_intentionally_ignore_identity() -> None:
    connection = DatabaseConnection(
        id="oracle-production",
        display_name="Production",
        environment=Environment.PRODUCTION,
        host="oracle.invalid",
        service_name="TEST",
        credential_strategy=CredentialStrategy.PERSONAL_OR_SHARED_READONLY,
        approval_required=True,
    )
    credential = OracleCredential(
        username="readonly",
        password=SecretStr("not-real"),
        mode=CredentialMode.SHARED_READONLY,
        binding_id=None,
        version=1,
    )
    first = principal("one")
    second = principal("two")
    assert PoolKey.for_operation(first, connection, credential) == PoolKey.for_operation(
        second, connection, credential
    )


def principal(subject: str) -> Principal:
    return Principal(
        internal_id=None,
        provider=AuthenticationProvider.KEYCLOAK,
        external_subject=subject,
        authority="issuer",
        display_name=None,
        roles=frozenset(),
        scopes=frozenset(),
    )
