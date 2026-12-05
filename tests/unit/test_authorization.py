import dataclasses

import pytest

from oracle_mcp.application.authorization import AuthorizationService, Capability
from oracle_mcp.domain.connections import CredentialStrategy, DatabaseConnection, Environment
from oracle_mcp.domain.errors import AuthorizationError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal


def connection(environment: Environment) -> DatabaseConnection:
    return DatabaseConnection(
        id="oracle-test-db",
        display_name="Test",
        environment=environment,
        host="oracle.invalid",
        service_name="TEST",
        credential_strategy=(
            CredentialStrategy.PERSONAL
            if environment is Environment.DEVELOP
            else CredentialStrategy.PERSONAL_OR_SHARED_READONLY
        ),
        approval_required=environment is Environment.PRODUCTION,
        allowed_operations={"metadata", "read", "change_request"},
    )


def identity(*, roles: set[str] | None = None, scopes: set[str] | None = None) -> Principal:
    return Principal(
        internal_id=None,
        provider=AuthenticationProvider.KEYCLOAK,
        external_subject="subject",
        authority="issuer",
        display_name=None,
        roles=frozenset(roles or set()),
        scopes=frozenset(scopes or set()),
    )


def test_ordinary_user_role_can_read_shared_production_policy() -> None:
    service = AuthorizationService()
    service.require(
        identity(roles={"oracle-user"}, scopes={"oracle:read"}),
        connection(Environment.PRODUCTION),
        Capability.DATA_READ,
    )


def test_personal_oracle_privileges_do_not_grant_platform_change_scope() -> None:
    service = AuthorizationService()
    with pytest.raises(AuthorizationError) as error:
        service.require(
            identity(roles={"oracle-user"}),
            connection(Environment.PRODUCTION),
            Capability.CHANGE_REQUEST,
        )
    assert error.value.code == "INSUFFICIENT_SCOPE"


def test_approver_role_does_not_imply_execution_permission() -> None:
    service = AuthorizationService()
    with pytest.raises(AuthorizationError):
        service.require(
            identity(roles={"oracle-approver"}),
            connection(Environment.PRODUCTION),
            Capability.CHANGE_EXECUTE,
        )


def test_connection_policy_can_disable_an_otherwise_authorized_operation() -> None:
    target = connection(Environment.PRODUCTION).model_copy(
        update={"allowed_operations": {"metadata"}}
    )
    with pytest.raises(AuthorizationError) as error:
        AuthorizationService().require(
            identity(roles={"oracle-user"}, scopes={"oracle:read"}), target, Capability.DATA_READ
        )
    assert error.value.code == "OPERATION_FORBIDDEN"


@pytest.mark.parametrize("scopes", [set(), {"openid"}, {"oracle:change"}])
def test_scopes_narrow_roles(scopes: set[str]) -> None:
    assert not AuthorizationService().allows(
        identity(roles={"oracle-user"}, scopes=scopes), Capability.DATA_READ, Environment.DEVELOP
    )


def test_scopes_alone_grant_nothing() -> None:
    caller = identity(scopes={"oracle:read", "oracle:change", "oracle:production:approve"})
    service = AuthorizationService()
    for capability in Capability:
        assert not service.allows(caller, capability, Environment.PRODUCTION)


@pytest.mark.parametrize(
    "capability",
    [
        Capability.CHANGE_APPROVE,
        Capability.USER_MANAGE,
        Capability.AUDIT_READ,
        Capability.CONNECTION_MANAGE,
        Capability.POLICY_MANAGE,
    ],
)
def test_human_decisions_never_travel_over_a_bearer_token(capability: Capability) -> None:
    roles = {"oracle-administrator", "oracle-approver", "oracle-auditor"}
    scopes = {"oracle:read", "oracle:change"}
    service = AuthorizationService()
    assert not service.allows(identity(roles=roles, scopes=scopes), capability)
    browser = dataclasses.replace(identity(roles=roles), scope_limited=False)
    assert service.allows(browser, capability)


def test_change_needs_its_own_scope() -> None:
    service = AuthorizationService()
    roles = {"oracle-developer"}
    read_only = identity(roles=roles, scopes={"oracle:read"})
    full = identity(roles=roles, scopes={"oracle:read", "oracle:change"})
    assert not service.allows(read_only, Capability.CHANGE_REQUEST, Environment.DEVELOP)
    assert service.allows(full, Capability.CHANGE_REQUEST, Environment.DEVELOP)
    assert not service.allows(full, Capability.CHANGE_REQUEST, Environment.PRODUCTION)
