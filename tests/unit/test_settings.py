from pathlib import Path

import pytest
from pydantic import ValidationError

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.identity import AuthenticationProvider


def test_production_rejects_http_and_insecure_defaults() -> None:
    with pytest.raises(ValidationError):
        Settings(environment="production", public_base_url="http://example.org")


def test_csv_environment_values_are_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ORACLE_MCP_ALLOWED_HOSTS", "localhost,example.org")
    settings = Settings(_env_file=None)
    assert settings.allowed_hosts == ["localhost", "example.org"]


def test_authentication_provider_is_a_strict_enum() -> None:
    settings = Settings(auth_provider="oracle", environment="test", _env_file=None)
    assert settings.auth_provider is AuthenticationProvider.ORACLE
    with pytest.raises(ValidationError):
        Settings(auth_provider="disabled", environment="test", _env_file=None)


def production(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "environment": "production",
        "auth_provider": "oracle",
        "public_base_url": "https://oracle.example",
        "database_url": "postgresql+asyncpg://app:random@db/oracle_mcp",
        "encryption_keys": "key:value",
        "web_session_secret": "x" * 32,
    }
    return Settings(**{**values, **overrides}, _env_file=None)


def test_production_oracle_mode_uses_durable_storage_and_secure_cookies() -> None:
    assert production().secure_cookies is True


@pytest.mark.parametrize(
    "overrides",
    [
        {"encryption_keys": "dev-1:REPLACE_WITH_A_FERNET_KEY"},
        {"web_session_secret": "local-development-only-change-me-now"},
        {"database_url": "postgresql+asyncpg://u:local-only-postgres@db/x"},
        {"allowed_hosts": ["*"]},
        {"enable_production_execution": True},
        {"auth_provider": "keycloak", "oidc_realm_url": "http://keycloak/realms/x"},
        {"auth_provider": "keycloak", "oidc_realm_url": "https://keycloak/realms/x"},
    ],
)
def test_production_fails_closed(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        production(**overrides)


def test_role_mapping_is_explicit_and_case_insensitive() -> None:
    settings = Settings(
        environment="test",
        oracle_role_mappings="ADA=oracle-approver|oracle-auditor",
        oracle_admin_usernames="root_user",
        _env_file=None,
    )
    assert settings.oracle_roles("ada") == {"oracle-approver", "oracle-auditor"}
    assert settings.oracle_roles("ROOT_USER") == {"oracle-administrator"}
    assert settings.oracle_roles("someone") == frozenset()


def test_secret_files_take_precedence(tmp_path: Path) -> None:
    path = tmp_path / "key"
    path.write_text("from-file\n")
    settings = Settings(
        environment="test", metrics_token="inline", metrics_token_file=path, _env_file=None
    )
    assert settings.resolve_secret("metrics_token") == "from-file"


def test_compose_empty_oidc_overrides_use_public_realm() -> None:
    settings = Settings(
        oidc_realm_url="https://identity.example/realms/team",
        oidc_internal_realm_url="",
        oidc_jwks_url="",
        _env_file=None,
    )

    assert settings.backchannel_realm_url == settings.realm_url
    assert settings.jwks_url == "https://identity.example/realms/team/protocol/openid-connect/certs"
