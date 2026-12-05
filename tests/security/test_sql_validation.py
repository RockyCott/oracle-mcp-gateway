import pytest

from oracle_mcp.domain.errors import ValidationError
from oracle_mcp.domain.sql import Operation, SQLValidator, operation_fingerprint


@pytest.fixture
def validator() -> SQLValidator:
    return SQLValidator(max_sql_bytes=10_000)


def test_accepts_oracle_select_and_extracts_objects(validator: SQLValidator) -> None:
    result = validator.analyze(
        "WITH active AS (SELECT id FROM app.people WHERE enabled = :enabled) SELECT id FROM active",
        read_only=True,
    )
    assert result.operation is Operation.SELECT
    assert "PEOPLE" in result.objects


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 FROM dual; DELETE FROM users",
        "SELECT * FROM people FOR UPDATE",
        "UPDATE people SET name = 'x'",
        "BEGIN EXECUTE IMMEDIATE 'DROP TABLE people'; END;",
        "SELECT * FROM people@remote_db",
        "SELECT utl_http.request('https://example.org') FROM dual",
        "SELECT app.user_defined_function(id) FROM people",
        "SELECT app.people_seq.nextval FROM dual",
        "CALL dangerous_procedure()",
        "ALTER SESSION SET current_schema = SYSTEM",
    ],
)
def test_rejects_unsafe_read_queries(validator: SQLValidator, sql: str) -> None:
    with pytest.raises(ValidationError):
        validator.analyze(sql, read_only=True)


def test_requires_where_for_update_and_delete(validator: SQLValidator) -> None:
    with pytest.raises(ValidationError, match="WHERE"):
        validator.analyze("DELETE FROM app.people")


def test_fingerprint_is_canonical_and_covers_bind_values() -> None:
    common = {
        "connection_id": "oracle-production",
        "credential_binding_id": "binding-1",
        "credential_version": 2,
        "canonical_sql": "UPDATE PEOPLE SET STATUS = :status WHERE ID = :id",
        "policy_version": "v1",
    }
    first = operation_fingerprint(bind_parameters={"status": "A", "id": 1}, **common)
    reordered = operation_fingerprint(bind_parameters={"id": 1, "status": "A"}, **common)
    changed = operation_fingerprint(bind_parameters={"id": 2, "status": "A"}, **common)
    assert first == reordered
    assert first != changed
