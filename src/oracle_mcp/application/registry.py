from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel

from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.errors import OracleMCPError


class ConnectionFile(BaseModel):
    connections: list[DatabaseConnection]


class ConnectionRegistry:
    """Immutable allowlisted registry loaded from operator-controlled configuration."""

    def __init__(self, connections: list[DatabaseConnection]) -> None:
        by_id = {connection.id: connection for connection in connections}
        if len(by_id) != len(connections):
            raise ValueError("connection identifiers must be unique")
        self._connections = by_id

    @classmethod
    def from_yaml(cls, path: Path) -> ConnectionRegistry:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return cls(ConnectionFile.model_validate(data).connections)

    def list_available(self) -> list[DatabaseConnection]:
        return sorted(
            (connection for connection in self._connections.values() if connection.enabled),
            key=lambda connection: connection.id,
        )

    def list_registered(self) -> list[DatabaseConnection]:
        """Return the complete operator registry, including disabled targets."""
        return sorted(self._connections.values(), key=lambda connection: connection.id)

    def for_personal_mode(self, connection_id: str) -> ConnectionRegistry:
        """Select only the configured target for the local bearer identity."""
        try:
            connection = self.get(connection_id)
        except OracleMCPError:
            raise ValueError("LOCAL_CONNECTION_ID must select an enabled connection") from None
        return ConnectionRegistry([connection])

    def get(self, connection_id: str) -> DatabaseConnection:
        try:
            connection = self._connections[connection_id]
        except KeyError as exc:
            raise OracleMCPError(
                "UNKNOWN_CONNECTION", "The requested database connection is not registered.", 404
            ) from exc
        if not connection.enabled:
            raise OracleMCPError(
                "DISABLED_CONNECTION", "The requested database connection is disabled.", 403
            )
        return connection
