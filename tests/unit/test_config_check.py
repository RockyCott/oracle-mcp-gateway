from pathlib import Path

import pytest

from oracle_mcp.config.check import validate_configuration
from oracle_mcp.config.settings import Settings


def valid_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "environment": "test",
        "connections_config_path": Path("config/connections.example.yaml"),
        "encryption_keys": "local-1:test-key",
        "web_session_secret": "x" * 32,
        "prod_shared_enabled": False,
        "_env_file": None,
    }
    values.update(overrides)
    return Settings(**values)


def test_configuration_check_accepts_safe_example() -> None:
    report = validate_configuration(valid_settings())
    assert report.connection_count == 2
    assert "oracle-develop has no schema allowlist" in report.warnings


def test_configuration_check_rejects_incomplete_shared_credential() -> None:
    settings = valid_settings(
        prod_shared_enabled=True,
        prod_shared_username="reader",
        prod_shared_password="",
    )
    with pytest.raises(ValueError, match="configured together"):
        validate_configuration(settings)
