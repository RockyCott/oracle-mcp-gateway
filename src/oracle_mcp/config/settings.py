from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import AnyHttpUrl, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from oracle_mcp.domain.connections import DEFAULT_QUERY_ROWS, MAX_QUERY_ROWS
from oracle_mcp.domain.identity import AuthenticationProvider


class Settings(BaseSettings):
    """Runtime configuration. Production validation intentionally fails closed."""

    model_config = SettingsConfigDict(
        env_prefix="ORACLE_MCP_",
        env_file=".env",
        env_file_encoding="utf-8",
        env_parse_none_str="null",
        extra="ignore",
        hide_input_in_errors=True,
    )

    environment: Literal["development", "test", "production"] = "development"
    auth_provider: AuthenticationProvider = AuthenticationProvider.KEYCLOAK
    public_base_url: AnyHttpUrl = AnyHttpUrl("http://localhost:8000")
    database_url: SecretStr = SecretStr("postgresql+asyncpg://localhost/oracle_mcp")
    database_url_file: Path | None = None
    encryption_keys: SecretStr = SecretStr("")
    encryption_keys_file: Path | None = None

    oidc_realm_url: AnyHttpUrl = AnyHttpUrl("http://localhost:8080/realms/oracle-mcp")
    oidc_jwks_url: AnyHttpUrl | None = None
    # Server-to-server realm URL; browser redirects and issuer checks stay public.
    oidc_internal_realm_url: AnyHttpUrl | None = None
    oidc_audience: str = "oracle-mcp"
    oidc_required_scopes: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["openid", "oracle:read"]
    )
    web_client_id: str = "oracle-mcp-web"
    web_client_secret: SecretStr = SecretStr("")
    web_client_secret_file: Path | None = None
    web_session_secret: SecretStr = SecretStr("local-development-only-change-me")
    web_session_secret_file: Path | None = None
    oracle_auth_connection_ids: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["oracle-develop"]
    )
    oracle_admin_usernames: Annotated[list[str], NoDecode] = Field(default_factory=list)
    local_connection_id: str = ""
    local_username: SecretStr = SecretStr("")
    local_username_file: Path | None = None
    local_password: SecretStr = SecretStr("")
    local_password_file: Path | None = None
    local_mcp_token: SecretStr = SecretStr("")
    local_mcp_token_file: Path | None = None
    # USER=role|role entries, for example ADA=oracle-approver|oracle-auditor.
    oracle_role_mappings: Annotated[list[str], NoDecode] = Field(default_factory=list)

    connections_config_path: Path = Path("config/connections.example.yaml")
    prod_shared_username: SecretStr = SecretStr("")
    prod_shared_username_file: Path | None = None
    prod_shared_password: SecretStr = SecretStr("")
    prod_shared_password_file: Path | None = None
    prod_shared_enabled: bool = True

    allowed_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1", "testserver"]
    )
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:8000"]
    )
    trusted_proxy_ips: Annotated[list[str], NoDecode] = Field(default_factory=list)
    default_language: Literal["en"] = "en"
    log_level: str = "INFO"

    query_timeout: int = Field(default=20, ge=1, le=300)
    max_query_rows: int = Field(default=DEFAULT_QUERY_ROWS, ge=1, le=MAX_QUERY_ROWS)
    max_response_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    max_sql_bytes: int = Field(default=100_000, ge=1_000, le=1_000_000)
    max_lob_bytes: int = Field(default=65_536, ge=256, le=1_048_576)
    rate_limit: int = Field(default=240, ge=1, le=10_000)
    max_request_bytes: int = Field(default=1_048_576, ge=10_000, le=20_971_520)
    throttle_attempts: int = Field(default=5, ge=1, le=100)
    throttle_window: int = Field(default=900, ge=60, le=86_400)
    max_concurrent_per_user: int = Field(default=4, ge=1, le=50)
    max_oracle_pools: int = Field(default=50, ge=1, le=1_000)
    pool_idle_seconds: int = Field(default=600, ge=30, le=86_400)
    web_session_ttl: int | None = Field(default=None, ge=300, le=2_592_000)
    web_session_idle_ttl: int | None = Field(default=None, ge=60, le=86_400)
    oauth_access_token_ttl: int = Field(default=3_600, ge=60, le=86_400)
    oauth_refresh_token_ttl: int | None = Field(default=None, ge=300, le=2_592_000)
    allow_persistent_credentials: bool = True
    persistent_credential_ttl: int = Field(default=2_592_000, ge=3_600, le=31_536_000)
    change_max_affected_rows: int = Field(default=1_000, ge=1, le=1_000_000)
    audit_retention_days: int = Field(default=730, ge=30, le=3_650)
    metrics_token: SecretStr = SecretStr("")
    metrics_token_file: Path | None = None
    account_link_ttl: int = Field(default=600, ge=60, le=3600)
    direct_login_credential_ttl: int = Field(default=3600, ge=300, le=86_400)
    approval_ttl: int = Field(default=1800, ge=300, le=86_400)
    enable_production_execution: bool = False
    oracle_driver_mode: Literal["thin", "thick"] = "thin"
    oracle_client_lib_dir: Path | None = None

    @field_validator(
        "oidc_required_scopes",
        "allowed_hosts",
        "allowed_origins",
        "trusted_proxy_ips",
        "oracle_auth_connection_ids",
        "oracle_admin_usernames",
        "oracle_role_mappings",
        mode="before",
    )
    @classmethod
    def split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()]
        return value

    @field_validator("oidc_internal_realm_url", "oidc_jwks_url", mode="before")
    @classmethod
    def optional_oidc_url(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @model_validator(mode="after")
    def enforce_production_security(self) -> Settings:
        if self.auth_provider is AuthenticationProvider.KEYCLOAK:
            if self.web_session_ttl is None:
                self.web_session_ttl = 28_800
            if self.web_session_idle_ttl is None:
                self.web_session_idle_ttl = 1_800
        if self.auth_provider is AuthenticationProvider.LOCAL:
            loopback = {"localhost", "127.0.0.1", "::1", "[::1]"}
            if (
                self.environment == "production"
                or self.public_base_url.host not in loopback
                or not set(self.allowed_hosts) <= loopback
            ):
                raise ValueError("local authentication requires development and loopback hosts")
            if self.enable_production_execution:
                raise ValueError("local authentication is read-only")
            local_user = self.resolve_secret("local_username").strip()
            local_password = self.resolve_secret("local_password")
            if bool(local_user) != bool(local_password) or (
                local_user and not self.local_connection_id.strip()
            ):
                raise ValueError(
                    "legacy local Oracle credentials require LOCAL_CONNECTION_ID, "
                    "LOCAL_USERNAME and LOCAL_PASSWORD together"
                )
            if not local_user and not self.allow_persistent_credentials:
                raise ValueError("local portal mode requires encrypted credential storage")
            token = self.resolve_secret("local_mcp_token")
            if len(token) < 32 or not token.isascii() or any(c.isspace() for c in token):
                raise ValueError("configure LOCAL_MCP_TOKEN with at least 32 random characters")
            if not local_user and len(token) > 256:
                raise ValueError(
                    "LOCAL_MCP_TOKEN for the local portal must be at most 256 characters"
                )
            if token == local_password:
                raise ValueError("LOCAL_MCP_TOKEN must differ from LOCAL_PASSWORD")
            shared_user = self.resolve_secret("prod_shared_username").strip()
            if shared_user and shared_user.upper() == local_user.upper():
                raise ValueError(
                    "the shared Oracle account cannot be used as the personal identity"
                )
        if self.environment != "production":
            return self
        if self.public_base_url.scheme != "https":
            raise ValueError("production public_base_url must use HTTPS")
        if "*" in self.allowed_hosts or "*" in self.allowed_origins:
            raise ValueError("wildcard hosts and origins are forbidden in production")
        if len(self.resolve_secret("web_session_secret")) < 32:
            raise ValueError("production web session secret must contain at least 32 characters")
        if not self.resolve_secret("encryption_keys"):
            raise ValueError("production encryption keys are required")
        if self.auth_provider is AuthenticationProvider.KEYCLOAK:
            if self.oidc_realm_url.scheme != "https":
                raise ValueError("production Keycloak realm URL must use HTTPS")
            if not self.resolve_secret("web_client_secret"):
                raise ValueError("production Keycloak web client secret is required")
        if self.enable_production_execution:
            raise ValueError(
                "production execution cannot be enabled until deployment verification "
                "is implemented"
            )
        for name in ("web_session_secret", "encryption_keys", "web_client_secret"):
            if _is_placeholder(self.resolve_secret(name)):
                raise ValueError(f"production {name} still contains a placeholder value")
        if _is_placeholder(self.resolve_secret("database_url")):
            raise ValueError("production database_url still contains a placeholder value")
        return self

    @property
    def local_portal_enabled(self) -> bool:
        return (
            self.auth_provider is AuthenticationProvider.LOCAL
            and not self.resolve_secret("local_username").strip()
        )

    @property
    def secure_cookies(self) -> bool:
        return self.public_base_url.scheme == "https"

    @property
    def base_url(self) -> str:
        return str(self.public_base_url).rstrip("/")

    @property
    def realm_url(self) -> str:
        return str(self.oidc_realm_url).rstrip("/")

    @property
    def backchannel_realm_url(self) -> str:
        return str(self.oidc_internal_realm_url or self.oidc_realm_url).rstrip("/")

    @property
    def jwks_url(self) -> str:
        if self.oidc_jwks_url is not None:
            return str(self.oidc_jwks_url)
        return f"{self.backchannel_realm_url}/protocol/openid-connect/certs"

    def oracle_roles(self, username: str) -> frozenset[str]:
        """Explicit operator mapping; an Oracle username alone grants no privilege."""
        normalized = username.strip().upper()
        roles: set[str] = set()
        for entry in self.oracle_role_mappings:
            name, separator, value = entry.partition("=")
            if separator and name.strip().upper() == normalized:
                roles.update(part.strip() for part in value.split("|") if part.strip())
        if normalized in {item.upper() for item in self.oracle_admin_usernames}:
            roles.add("oracle-administrator")
        return frozenset(roles)

    def resolve_secret(self, name: str) -> str:
        """Read a sensitive setting from its dedicated file when configured."""
        file_path = getattr(self, f"{name}_file", None)
        if file_path is not None:
            return Path(file_path).read_text(encoding="utf-8").strip()
        value = getattr(self, name)
        return value.get_secret_value() if isinstance(value, SecretStr) else str(value)


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in ("replace_", "local-only", "local-development-only"))


@lru_cache
def get_settings() -> Settings:
    return Settings()
