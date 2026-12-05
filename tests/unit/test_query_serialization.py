from datetime import UTC, datetime
from decimal import Decimal

from oracle_mcp.application.query_service import QueryService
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
