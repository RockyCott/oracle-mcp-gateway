from pathlib import Path

import pytest

from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.domain.errors import OracleMCPError


def test_example_registry_exposes_only_enabled_safe_connections() -> None:
    registry = ConnectionRegistry.from_yaml(Path("config/connections.example.yaml"))
    connections = registry.list_available()
    assert [item.id for item in connections] == ["oracle-develop"]
    assert "host" not in connections[0].safe_summary()


def test_disabled_production_connection_fails_closed() -> None:
    registry = ConnectionRegistry.from_yaml(Path("config/connections.example.yaml"))
    with pytest.raises(OracleMCPError) as error:
        registry.get("oracle-production")
    assert error.value.code == "DISABLED_CONNECTION"
