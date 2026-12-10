from datetime import UTC, datetime
from decimal import Decimal
from itertools import islice
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from oracle_mcp.application.query_service import QueryService
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.sql import SQLValidator


def service() -> QueryService:
    return QueryService(
        Settings(environment="test", max_lob_bytes=256, _env_file=None),
        SQLValidator(),
    )


def test_serialization_preserves_number_precision_and_dates() -> None:
    query = service()
    assert query._serialize_value(Decimal("1234567890.123456789")) == "1234567890.123456789"
    assert query._serialize_value(datetime(2026, 12, 2, tzinfo=UTC)) == "2026-12-02T00:00:00+00:00"


def test_binary_values_are_bounded_and_base64_encoded() -> None:
    result = service()._serialize_value(b"a" * 300)
    assert result["encoding"] == "base64"
    assert result["truncated"] is True


@pytest.mark.parametrize(("available", "truncated"), [(5_000, False), (5_001, True)])
async def test_default_fetch_limits_and_truncation(available: int, truncated: bool) -> None:
    query = service()
    targets = ConnectionRegistry.from_yaml(Path("config/connections.example.yaml"))
    assert [query.limits(target).max_rows for target in targets.list_registered()] == [5_000, 5_000]
    connection = targets.get("oracle-develop")
    remaining = iter(range(available))
    cursor = MagicMock(description=[])
    cursor.execute = AsyncMock()
    cursor.fetchmany = AsyncMock(
        side_effect=lambda count: [(value,) for value in islice(remaining, count)]
    )
    oracle = MagicMock()
    oracle.cursor.return_value = cursor

    result = await query.fetch(oracle, connection, "SELECT 1 FROM DUAL", {})

    assert (result.row_count, result.truncated) == (5_000, truncated)
    assert max(call.args[0] for call in cursor.fetchmany.await_args_list) == 100
    cursor.close.assert_called_once()
