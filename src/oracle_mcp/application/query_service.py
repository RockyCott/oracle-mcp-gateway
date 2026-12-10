from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Any

import oracledb

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.errors import OracleMCPError, ValidationError
from oracle_mcp.domain.sql import ObjectRef, SQLAnalysis, SQLValidator, enforce_schema_policy

_BIND_TYPES = (str, int, float, bool, type(None))


@dataclass(frozen=True, slots=True)
class RowSet:
    columns: list[str]
    rows: list[list[Any]]
    truncated: bool

    @property
    def row_count(self) -> int:
        return len(self.rows)

    def as_dicts(self) -> list[dict[str, Any]]:
        names = [name.lower() for name in self.columns]
        return [dict(zip(names, row, strict=True)) for row in self.rows]


@dataclass(frozen=True, slots=True)
class QueryLimits:
    max_rows: int
    max_response_bytes: int
    timeout_seconds: int


class QueryService:
    """Bounded reads over an already acquired, read-only Oracle connection."""

    def __init__(self, settings: Settings, validator: SQLValidator) -> None:
        self._settings = settings
        self._validator = validator

    @property
    def validator(self) -> SQLValidator:
        return self._validator

    def limits(self, connection: DatabaseConnection) -> QueryLimits:
        return QueryLimits(
            max_rows=min(connection.max_rows, self._settings.max_query_rows),
            max_response_bytes=min(
                connection.max_response_bytes, self._settings.max_response_bytes
            ),
            timeout_seconds=min(connection.query_timeout_seconds, self._settings.query_timeout),
        )

    def validate(self, connection: DatabaseConnection, sql: str) -> SQLAnalysis:
        analysis = self._validator.analyze(sql, read_only=True)
        enforce_schema_policy(
            analysis.references, connection.allowed_schemas, connection.restricted_objects
        )
        return analysis

    async def execute_read(
        self,
        oracle: oracledb.AsyncConnection,
        connection: DatabaseConnection,
        sql: str,
        binds: dict[str, Any],
        *,
        max_rows: int | None = None,
    ) -> RowSet:
        analysis = self.validate(connection, sql)
        validate_binds(binds)
        await self.enforce_resolved_objects(
            oracle, connection, analysis.references, analysis.bare_columns
        )
        return await self.fetch(
            oracle, connection, analysis.executable_sql, binds, max_rows=max_rows
        )

    async def fetch(
        self,
        oracle: oracledb.AsyncConnection,
        connection: DatabaseConnection,
        sql: str,
        binds: dict[str, Any],
        *,
        max_rows: int | None = None,
    ) -> RowSet:
        """Run already validated client SQL with the connection's result limits."""
        limits = self.limits(connection)
        limit = min(limits.max_rows, max_rows or limits.max_rows)
        return await self._fetch(oracle, sql, binds, limit, limits.max_response_bytes)

    async def fetch_internal(
        self,
        oracle: oracledb.AsyncConnection,
        connection: DatabaseConnection,
        sql: str,
        binds: dict[str, Any],
        *,
        max_rows: int,
    ) -> RowSet:
        """Run server-authored dictionary SQL; metadata is not limited by data-row policy."""
        return await self._fetch(
            oracle, sql, binds, max_rows, self.limits(connection).max_response_bytes
        )

    async def _fetch(
        self,
        oracle: oracledb.AsyncConnection,
        sql: str,
        binds: dict[str, Any],
        limit: int,
        max_response_bytes: int,
    ) -> RowSet:
        cursor = oracle.cursor()
        cursor.arraysize = min(limit + 1, 100)
        cursor.prefetchrows = min(limit + 1, 100)
        serialized: list[list[Any]] = []
        current_bytes = 2  # Opening and closing brackets for the rows array.
        try:
            await cursor.execute(sql, binds, fetch_lobs=False, fetch_decimals=True)
            columns = [item.name for item in cursor.description or []]
            while True:
                batch_size = min(cursor.arraysize, limit + 1 - len(serialized))
                fetched = await cursor.fetchmany(batch_size)
                for row in fetched:
                    if len(serialized) == limit:
                        return RowSet(columns, serialized, truncated=True)
                    safe_row = [self._serialize_value(value) for value in row]
                    row_size = len(
                        json.dumps(safe_row, ensure_ascii=False, separators=(",", ":")).encode(
                            "utf-8"
                        )
                    ) + bool(serialized)
                    if current_bytes + row_size > max_response_bytes:
                        return RowSet(columns, serialized, truncated=True)
                    serialized.append(safe_row)
                    current_bytes += row_size
                if len(fetched) < batch_size:
                    return RowSet(columns, serialized, truncated=False)
        finally:
            cursor.close()

    async def enforce_resolved_objects(
        self,
        oracle: oracledb.AsyncConnection,
        connection: DatabaseConnection,
        references: tuple[ObjectRef, ...],
        bare_columns: tuple[str, ...],
    ) -> None:
        """Resolve names exactly as Oracle will and apply the schema policy again.

        Unqualified names and synonyms would otherwise sidestep the static allowlist.
        """
        resolved: list[ObjectRef] = []
        for reference in references:
            resolved.append(await self._resolve(oracle, reference))
        enforce_schema_policy(
            tuple(resolved), connection.allowed_schemas, connection.restricted_objects
        )
        if bare_columns:
            await self._reject_function_names(oracle, resolved, bare_columns)

    async def _resolve(
        self, oracle: oracledb.AsyncConnection, reference: ObjectRef, depth: int = 0
    ) -> ObjectRef:
        if reference.name == "DUAL" and reference.schema in {None, "SYS"}:
            return ObjectRef("SYS", "DUAL")
        if depth > 5:
            raise ValidationError("The object resolves through too many synonyms.")
        row = await _fetch_one(
            oracle,
            """
            SELECT owner, object_type FROM (
              SELECT owner, object_type, CASE owner WHEN 'PUBLIC' THEN 1 ELSE 0 END AS priority
              FROM all_objects
              WHERE object_name = :name
                AND object_type IN ('TABLE', 'VIEW', 'MATERIALIZED VIEW', 'SYNONYM', 'SEQUENCE')
                AND owner IN (NVL(:owner, SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')),
                              CASE WHEN :owner IS NULL THEN 'PUBLIC' ELSE :owner END)
              ORDER BY priority
            ) WHERE ROWNUM = 1
            """,
            {"name": reference.name, "owner": reference.schema},
        )
        if row is None:
            raise OracleMCPError(
                "OBJECT_NOT_FOUND",
                "The object does not exist or the Oracle account cannot see it.",
                404,
                details={"object": str(reference)},
            )
        owner, object_type = str(row[0]), str(row[1])
        if object_type != "SYNONYM":
            return ObjectRef(owner, reference.name)
        synonym = await _fetch_one(
            oracle,
            "SELECT table_owner, table_name, db_link FROM all_synonyms "
            "WHERE owner = :owner AND synonym_name = :name",
            {"owner": owner, "name": reference.name},
        )
        if synonym is None or synonym[2] is not None or synonym[0] is None:
            raise OracleMCPError(
                "OPERATION_FORBIDDEN", "The synonym does not resolve to a local object.", 403
            )
        return await self._resolve(oracle, ObjectRef(str(synonym[0]), str(synonym[1])), depth + 1)

    @staticmethod
    async def _reject_function_names(
        oracle: oracledb.AsyncConnection,
        resolved: list[ObjectRef],
        bare_columns: tuple[str, ...],
    ) -> None:
        """A bare name may be a parameterless stored function instead of a column."""
        for name in bare_columns:
            function = await _fetch_one(
                oracle,
                """
                SELECT 1 FROM all_objects
                WHERE object_name = :name
                  AND owner IN (SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'), 'PUBLIC')
                  AND object_type IN ('FUNCTION', 'SYNONYM') AND ROWNUM = 1
                """,
                {"name": name},
            )
            if function is None:
                continue
            for reference in resolved:
                column = await _fetch_one(
                    oracle,
                    "SELECT 1 FROM all_tab_cols WHERE owner = :owner AND table_name = :tab "
                    "AND column_name = :col",
                    {"owner": reference.schema, "tab": reference.name, "col": name},
                )
                if column is not None:
                    break
            else:
                raise ValidationError("An unqualified name resolves to a stored function.")

    def _serialize_value(self, value: Any) -> Any:
        if value is None or isinstance(value, (str, bool, int)):
            if isinstance(value, str) and len(value.encode("utf-8")) > self._settings.max_lob_bytes:
                return value.encode("utf-8")[: self._settings.max_lob_bytes].decode(
                    "utf-8", errors="replace"
                )
            return value
        if isinstance(value, Decimal):
            return str(value)
        if isinstance(value, float):
            return repr(value)
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, timedelta):
            return str(value)
        if isinstance(value, bytes):
            bounded = value[: self._settings.max_lob_bytes]
            return {
                "encoding": "base64",
                "data": base64.b64encode(bounded).decode("ascii"),
                "truncated": len(value) > len(bounded),
            }
        if isinstance(value, oracledb.IntervalYM):
            return f"{value.years}-{value.months}"
        if isinstance(value, (dict, list)):
            return json.loads(json.dumps(value, default=str))
        raise OracleMCPError(
            "RESULT_SERIALIZATION_FAILED", "Oracle returned an unsupported data type.", 422
        )


def validate_binds(binds: dict[str, Any]) -> None:
    if len(binds) > 200:
        raise OracleMCPError("INVALID_BINDS", "Too many bind parameters.", 422)
    for name, value in binds.items():
        if not name.replace("_", "").isalnum() or len(name) > 30:
            raise OracleMCPError("INVALID_BINDS", "A bind parameter name is invalid.", 422)
        if not isinstance(value, _BIND_TYPES) or (isinstance(value, str) and len(value) > 32_000):
            raise OracleMCPError(
                "INVALID_BINDS", "Bind values must be bounded strings, numbers or booleans.", 422
            )


async def _fetch_one(
    oracle: oracledb.AsyncConnection, sql: str, binds: dict[str, Any]
) -> tuple[Any, ...] | None:
    cursor = oracle.cursor()
    try:
        await cursor.execute(sql, binds)
        row: tuple[Any, ...] | None = await cursor.fetchone()
        return row
    finally:
        cursor.close()
