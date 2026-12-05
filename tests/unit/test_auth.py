import json
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_urlsafe

import pytest
from fastmcp.server.auth import AccessToken, RemoteAuthProvider
from pydantic import AnyUrl, ValidationError

from oracle_mcp.application.authorization import AuthorizationService, Capability
from oracle_mcp.application.credential_service import CredentialService
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider
from oracle_mcp.infrastructure.auth import build_auth_provider, principal_from_access_token
from oracle_mcp.infrastructure.oauth_provider import PostgresOAuthProvider, _safe_redirect
from oracle_mcp.infrastructure.postgres.database import create_engine, create_session_factory


def test_keycloak_provider_is_selected_explicitly() -> None:
    settings = Settings(auth_provider="keycloak", environment="test", _env_file=None)
    assert isinstance(build_auth_provider(settings), RemoteAuthProvider)


async def test_personal_provider_uses_only_the_operator_target_and_credential() -> None:
    local_token = token_urlsafe()
    password = token_urlsafe()
    settings = Settings(
        auth_provider="local",
        environment="test",
        allowed_hosts=["localhost"],
        local_connection_id="oracle-develop",
        local_username="operator",
        local_password=password,
        local_mcp_token=local_token,
        _env_file=None,
    )
    provider = build_auth_provider(settings)
    assert await provider.verify_token(password) is None
    token = await provider.verify_token(local_token)
    identity = principal_from_access_token(token, AuthenticationProvider.LOCAL)
    registry = ConnectionRegistry.from_yaml(settings.connections_config_path)
    selected = registry.for_personal_mode(settings.local_connection_id)
    assert [target.id for target in selected.list_available()] == ["oracle-develop"]
    target = selected.get("oracle-develop")
    engine = create_engine(settings)
    try:
        service = CredentialService(settings, create_session_factory(engine))
        credential = await service.resolve(identity, target, CredentialMode.AUTO)
        assert credential.password.get_secret_value() == password
        assert credential.binding_id is None
        authorization = AuthorizationService()
        assert authorization.allows(identity, Capability.DATA_READ, target.environment)
        assert not authorization.allows(identity, Capability.CHANGE_REQUEST, target.environment)
        with pytest.raises(OracleMCPError, match="personal target"):
            await service.resolve(identity, target, CredentialMode.SHARED_READONLY)
        service.reject_local_credential()
        with pytest.raises(OracleMCPError) as error:
            await service.resolve(identity, target, CredentialMode.AUTO)
        assert error.value.code == "ORACLE_LOCAL_CREDENTIAL_INVALID"
    finally:
        await engine.dispose()


@pytest.mark.parametrize(
    "overrides",
    [
        {"environment": "production"},
        {"public_base_url": "https://mcp.example.com"},
        {"allowed_hosts": ["*"]},
    ],
)
def test_personal_provider_rejects_public_configuration(overrides: dict[str, object]) -> None:
    config = {
        "auth_provider": "local",
        "environment": "development",
        "allowed_hosts": ["localhost"],
        "local_connection_id": "oracle-develop",
        "local_username": "operator",
        "local_password": token_urlsafe(),
        "local_mcp_token": token_urlsafe(),
    }
    with pytest.raises(ValidationError, match="loopback hosts"):
        Settings(_env_file=None, **(config | overrides))


def test_local_keycloak_realm_uses_required_read_scope() -> None:
    realm_path = Path(__file__).parents[2] / "infra" / "keycloak" / "realm-export.json"
    realm = json.loads(realm_path.read_text(encoding="utf-8"))
    scope_names = {scope["name"] for scope in realm["clientScopes"]}
    protected_client = next(
        client for client in realm["clients"] if client["clientId"] == "oracle-mcp"
    )

    assert "oracle:read" in scope_names
    assert "oracle:read" in protected_client["defaultClientScopes"]
    assert realm["registrationAllowed"] is False


def test_realm_is_least_privilege_and_carries_no_literal_secret() -> None:
    realm_path = Path(__file__).parents[2] / "infra" / "keycloak" / "realm-export.json"
    realm = json.loads(realm_path.read_text(encoding="utf-8"))
    clients = {client["clientId"]: client for client in realm["clients"]}
    assert "oracle:change" in clients["oracle-mcp"]["optionalClientScopes"]
    assert all(not client["directAccessGrantsEnabled"] for client in clients.values())
    assert clients["oracle-mcp-web"]["secret"] == "${ORACLE_MCP_WEB_CLIENT_SECRET}"
    for user in realm["users"]:
        assert user["credentials"][0]["value"] == "${LOCAL_USER_PASSWORD}"


def oracle_settings(**overrides: object) -> Settings:
    return Settings(
        auth_provider="oracle",
        environment="test",
        web_session_secret="synthetic-session-secret-0123456789",
        _env_file=None,
        **overrides,
    )


def test_oracle_provider_requires_and_uses_eligible_registry() -> None:
    settings = oracle_settings()
    registry = ConnectionRegistry.from_yaml(Path("config/connections.example.yaml"))
    sessions = create_session_factory(create_engine(settings))
    provider = build_auth_provider(settings, registry, sessions)
    assert isinstance(provider, PostgresOAuthProvider)
    with pytest.raises(ValueError, match="explicitly eligible"):
        build_auth_provider(
            oracle_settings(oracle_auth_connection_ids=["oracle-production"]), registry, sessions
        )


@pytest.mark.parametrize(
    ("uri", "accepted"),
    [
        ("https://client.example/callback", True),
        ("http://127.0.0.1:4000/callback", True),
        ("http://localhost/callback", True),
        ("com.example.client:/callback", True),
        ("http://client.example/callback", False),
        ("javascript:alert(1)", False),
        ("https://client.example/callback#fragment", False),
    ],
)
def test_dynamic_registration_accepts_only_safe_redirects(uri: str, accepted: bool) -> None:
    assert _safe_redirect(AnyUrl(uri)) is accepted


@pytest.mark.parametrize("kind", ["ID", "Refresh", "Logout"])
def test_only_access_tokens_authenticate_mcp(kind: str) -> None:
    token = AccessToken(
        token=token_urlsafe(),
        client_id="client",
        scopes=["oracle:read"],
        subject="s",
        claims={"iss": "https://identity.example", "sub": "s", "typ": kind},
    )
    with pytest.raises(OracleMCPError) as error:
        principal_from_access_token(token, AuthenticationProvider.KEYCLOAK)
    assert error.value.code == "AUTHENTICATION_REQUIRED"


def test_verified_keycloak_token_maps_to_common_principal() -> None:
    token = AccessToken(
        token=token_urlsafe(),
        client_id="mcp-client",
        scopes=["oracle:read"],
        subject="subject-1",
        claims={
            "iss": "https://identity.example/realm",
            "sub": "subject-1",
            "preferred_username": "Ada",
            "realm_access": {"roles": ["oracle-user"]},
            "auth_time": 1_700_000_000,
            "sid": "session-1",
            "azp": "verified-claude",
        },
    )
    principal = principal_from_access_token(token, AuthenticationProvider.KEYCLOAK)
    assert principal.stable_key == ("https://identity.example/realm", "subject-1")
    assert principal.client_id == "verified-claude"
    assert principal.provider is AuthenticationProvider.KEYCLOAK
    assert principal.roles == frozenset({"oracle-user"})
    assert principal.authenticated_at == datetime.fromtimestamp(1_700_000_000, tz=UTC)


def test_missing_verified_identity_claims_fail_closed() -> None:
    token = AccessToken(token=token_urlsafe(), client_id="client", scopes=[])
    with pytest.raises(OracleMCPError) as error:
        principal_from_access_token(token, AuthenticationProvider.KEYCLOAK)
    assert error.value.code == "AUTHENTICATION_REQUIRED"


def test_direct_oauth_client_comes_from_server_token_record() -> None:
    token = AccessToken(
        token=token_urlsafe(),
        client_id="stored-client",
        scopes=["oracle:read"],
        claims={"iss": "https://gateway.example/oracle/develop", "sub": "ada", "azp": "ignored"},
    )
    principal = principal_from_access_token(token, AuthenticationProvider.ORACLE)
    assert principal.client_id == "stored-client"
    assert principal.from_payload(principal.to_payload()) == principal
