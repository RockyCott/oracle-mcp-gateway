from __future__ import annotations

import sys
from dataclasses import dataclass

from pydantic import ValidationError

from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.connections import Environment
from oracle_mcp.domain.identity import AuthenticationProvider


@dataclass(frozen=True, slots=True)
class ConfigurationReport:
    connection_count: int
    warnings: tuple[str, ...]


def validate_configuration(settings: Settings) -> ConfigurationReport:
    registry = ConnectionRegistry.from_yaml(settings.connections_config_path)
    if settings.auth_provider is AuthenticationProvider.LOCAL:
        if settings.local_connection_id:
            registry = registry.for_personal_mode(settings.local_connection_id)
        if not registry.list_available():
            raise ValueError("local mode needs at least one enabled Oracle connection")
    else:
        identifiers = {connection.id for connection in registry.list_registered()}
        missing = {"oracle-develop", "oracle-production"} - identifiers
        if missing:
            raise ValueError(
                f"required registered connections are missing: {', '.join(sorted(missing))}"
            )
    connections = registry.list_registered()

    if not settings.resolve_secret("encryption_keys"):
        raise ValueError("credential encryption keys are required")
    if len(settings.resolve_secret("web_session_secret")) < 32:
        raise ValueError("web session secret must contain at least 32 characters")

    warnings: list[str] = []
    for connection in connections:
        if connection.driver_mode.value != settings.oracle_driver_mode:
            raise ValueError(
                f"{connection.id} requires driver mode {connection.driver_mode.value}, "
                f"but the process uses {settings.oracle_driver_mode}"
            )
        if (
            settings.environment == "production"
            and connection.environment is Environment.PRODUCTION
            and not connection.allowed_schemas
        ):
            raise ValueError("oracle-production must define an explicit allowed_schemas allowlist")
        if not connection.allowed_schemas:
            warnings.append(f"{connection.id} has no schema allowlist")

    if settings.auth_provider is AuthenticationProvider.ORACLE:
        eligible = {
            connection.id for connection in connections if connection.authentication_enabled
        }
        configured = set(settings.oracle_auth_connection_ids)
        if not configured or not configured.issubset(eligible):
            raise ValueError("Oracle authentication targets are not enabled and eligible")

    shared_values = (
        settings.resolve_secret("prod_shared_username"),
        settings.resolve_secret("prod_shared_password"),
    )
    if settings.prod_shared_enabled and bool(shared_values[0]) != bool(shared_values[1]):
        raise ValueError("shared production username and password must be configured together")
    if settings.prod_shared_enabled and not all(shared_values):
        warnings.append("shared production access is enabled but has no credential")

    return ConfigurationReport(len(connections), tuple(warnings))


def main() -> int:
    try:
        settings = Settings()
        report = validate_configuration(settings)
    except (OSError, ValueError, ValidationError) as exc:
        print(f"Configuration invalid: {exc}", file=sys.stderr)
        return 2
    print(f"Configuration valid: {report.connection_count} enabled connection(s).")
    for warning in report.warnings:
        print(f"Warning: {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
