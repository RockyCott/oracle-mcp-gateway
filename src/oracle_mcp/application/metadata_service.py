from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import oracledb

from oracle_mcp.application.authorization import Capability
from oracle_mcp.application.operations import (
    OperationContext,
    OperationOutcome,
    OracleOperations,
)
from oracle_mcp.application.query_service import QueryService, RowSet
from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.errors import OracleMCPError, ValidationError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.domain.sql import ObjectRef, enforce_schema_policy, validate_dictionary_name
from oracle_mcp.domain.sql_functions import ORACLE_MAINTAINED_SCHEMAS

OBJECT_TYPES = (
    "TABLE", "VIEW", "MATERIALIZED VIEW", "INDEX", "SEQUENCE", "SYNONYM", "TRIGGER",
    "PROCEDURE", "FUNCTION", "PACKAGE", "TYPE",
)  # fmt: skip
SOURCE_TYPES = frozenset(
    {"PROCEDURE", "FUNCTION", "PACKAGE", "PACKAGE BODY", "TRIGGER", "TYPE", "TYPE BODY"}
)
_DDL_TYPES = frozenset({"TABLE", "INDEX", "SEQUENCE", "SYNONYM"})
_MAX_PAGE = 200


class MetadataService:
    """Bounded data-dictionary exploration through ALL_* views only."""

    def __init__(self, operations: OracleOperations, queries: QueryService) -> None:
        self._operations = operations
        self._queries = queries

    async def run(
        self,
        principal: Principal,
        connection_id: str,
        mode: CredentialMode,
        action: str,
        work: Callable[[OperationContext], Awaitable[dict[str, Any]]],
        **details: Any,
    ) -> dict[str, Any]:
        outcome: OperationOutcome[dict[str, Any]] = await self._operations.run(
            principal,
            connection_id,
            mode,
            Capability.METADATA_READ,
            f"metadata.{action}",
            work,
            operation="METADATA",
            details={key: value for key, value in details.items() if value is not None},
        )
        return {**outcome.envelope(), "data": outcome.value}

    async def list_schemas(
        self, principal: Principal, connection_id: str, mode: CredentialMode
    ) -> dict[str, Any]:
        async def work(context: OperationContext) -> dict[str, Any]:
            condition, binds = _schema_condition(context.connection, "owner")
            rows = await self._fetch(
                context,
                "SELECT owner AS schema_name, COUNT(*) AS visible_objects FROM all_objects "  # noqa: S608
                f"WHERE {condition} GROUP BY owner ORDER BY owner",
                binds,
                max_rows=500,
            )
            return {"schemas": rows.as_dicts(), "truncated": rows.truncated}

        return await self.run(principal, connection_id, mode, "list_schemas", work)

    async def list_objects(
        self,
        principal: Principal,
        connection_id: str,
        mode: CredentialMode,
        *,
        object_type: str | None = None,
        schema: str | None = None,
        name_pattern: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit, offset = _page(limit, offset)
        kind = _object_type(object_type) if object_type else None
        owner = validate_dictionary_name(schema) if schema else None

        async def work(context: OperationContext) -> dict[str, Any]:
            condition, binds = _schema_condition(context.connection, "o.owner", owner)
            conditions = [condition]
            if kind:
                conditions.append("o.object_type = :kind")
                binds["kind"] = kind
            else:
                names = [f":k{index}" for index in range(len(OBJECT_TYPES))]
                binds.update({f"k{index}": value for index, value in enumerate(OBJECT_TYPES)})
                conditions.append(f"o.object_type IN ({', '.join(names)})")
            if name_pattern:
                conditions.append("UPPER(o.object_name) LIKE :pattern ESCAPE '\\'")
                binds["pattern"] = _like(name_pattern)
            _restricted(context.connection, conditions, binds, "o.owner", "o.object_name")
            rows = await self._fetch(
                context,
                "SELECT o.owner AS schema_name, o.object_name, o.object_type, o.status, "  # noqa: S608
                "o.last_ddl_time FROM all_objects o "
                f"WHERE {' AND '.join(conditions)} "
                "ORDER BY o.owner, o.object_type, o.object_name, o.subobject_name "
                "OFFSET :skip ROWS FETCH NEXT :take ROWS ONLY",
                {**binds, "skip": offset, "take": limit + 1},
                max_rows=limit,
            )
            return {
                "objects": rows.as_dicts(),
                "limit": limit,
                "offset": offset,
                "next_offset": offset + limit if rows.truncated else None,
            }

        return await self.run(
            principal, connection_id, mode, "list_objects", work,
            object_type=kind, schema=owner, pattern=name_pattern,
        )  # fmt: skip

    async def describe_table(
        self,
        principal: Principal,
        connection_id: str,
        mode: CredentialMode,
        schema: str,
        name: str,
        sections: frozenset[str],
    ) -> dict[str, Any]:
        reference = _reference(schema, name)

        async def work(context: OperationContext) -> dict[str, Any]:
            _authorize(context.connection, reference)
            return await self.describe(context, reference, sections)

        return await self.run(
            principal, connection_id, mode, "describe_table", work, object=str(reference)
        )

    async def describe(
        self, context: OperationContext, reference: ObjectRef, sections: frozenset[str]
    ) -> dict[str, Any]:
        """Structural description, shared by describe and comparison operations."""
        binds = {"owner": reference.schema, "name": reference.name}
        columns = await self._fetch(
            context,
            """
            SELECT c.column_name, c.data_type, c.data_length, c.char_length, c.char_used,
                   c.data_precision, c.data_scale, c.nullable, c.data_default,
                   c.virtual_column, c.column_id, m.comments
            FROM all_tab_cols c
            LEFT JOIN all_col_comments m
              ON m.owner = c.owner AND m.table_name = c.table_name
             AND m.column_name = c.column_name
            WHERE c.owner = :owner AND c.table_name = :name AND c.hidden_column = 'NO'
            ORDER BY c.column_id
            """,
            binds,
            max_rows=1000,
        )
        if not columns.rows:
            raise OracleMCPError(
                "OBJECT_NOT_FOUND",
                "The object does not exist or the Oracle account cannot see it.",
                404,
            )
        result: dict[str, Any] = {"schema": reference.schema, "name": reference.name}
        if "columns" in sections:
            result["columns"] = [_column(item) for item in columns.as_dicts()]
        if "comments" in sections:
            comment = await self._fetch(
                context,
                "SELECT table_type, comments FROM all_tab_comments "
                "WHERE owner = :owner AND table_name = :name",
                binds,
            )
            result["comments"] = comment.as_dicts()[0]["comments"] if comment.rows else None
        if "constraints" in sections:
            result["constraints"] = await self._constraints(context, binds)
        if "indexes" in sections:
            result["indexes"] = await self._indexes(context, binds)
        if "triggers" in sections:
            triggers = await self._fetch(
                context,
                "SELECT trigger_name, trigger_type, triggering_event, status "
                "FROM all_triggers WHERE table_owner = :owner AND table_name = :name "
                "ORDER BY trigger_name",
                binds,
            )
            result["triggers"] = triggers.as_dicts()
        return result

    async def describe_view(
        self, principal: Principal, connection_id: str, mode: CredentialMode, schema: str, name: str
    ) -> dict[str, Any]:
        reference = _reference(schema, name)

        async def work(context: OperationContext) -> dict[str, Any]:
            _authorize(context.connection, reference)
            result = await self.describe(context, reference, frozenset({"columns", "comments"}))
            definition = await self._fetch(
                context,
                "SELECT text FROM all_views WHERE owner = :owner AND view_name = :name",
                {"owner": reference.schema, "name": reference.name},
            )
            if not definition.rows:
                raise OracleMCPError("OBJECT_NOT_FOUND", "The view is not visible.", 404)
            result["definition"] = definition.rows[0][0]
            return result

        return await self.run(
            principal, connection_id, mode, "describe_view", work, object=str(reference)
        )

    async def list_dependencies(
        self, principal: Principal, connection_id: str, mode: CredentialMode, schema: str, name: str
    ) -> dict[str, Any]:
        reference = _reference(schema, name)

        async def work(context: OperationContext) -> dict[str, Any]:
            _authorize(context.connection, reference)
            binds = {"owner": reference.schema, "name": reference.name}
            uses = await self._fetch(
                context,
                "SELECT DISTINCT referenced_owner, referenced_name, referenced_type, "
                "referenced_link_name FROM all_dependencies WHERE owner = :owner "
                "AND name = :name ORDER BY referenced_owner, referenced_name",
                binds,
            )
            used_by = await self._fetch(
                context,
                "SELECT DISTINCT owner, name, type FROM all_dependencies "
                "WHERE referenced_owner = :owner AND referenced_name = :name "
                "ORDER BY owner, name",
                binds,
            )
            return {
                "depends_on": uses.as_dicts(),
                "used_by": used_by.as_dicts(),
                "truncated": uses.truncated or used_by.truncated,
            }

        return await self.run(
            principal, connection_id, mode, "list_dependencies", work, object=str(reference)
        )

    async def describe_program_unit(
        self, principal: Principal, connection_id: str, mode: CredentialMode, schema: str, name: str
    ) -> dict[str, Any]:
        reference = _reference(schema, name)

        async def work(context: OperationContext) -> dict[str, Any]:
            _authorize(context.connection, reference)
            binds = {"owner": reference.schema, "name": reference.name}
            units = await self._fetch(
                context,
                "SELECT object_type, status, last_ddl_time FROM all_objects WHERE owner = :owner "
                "AND object_name = :name AND object_type IN "
                "('PROCEDURE', 'FUNCTION', 'PACKAGE', 'PACKAGE BODY', 'TRIGGER', 'TYPE')",
                binds,
            )
            if not units.rows:
                raise OracleMCPError("OBJECT_NOT_FOUND", "The program unit is not visible.", 404)
            arguments = await self._fetch(
                context,
                "SELECT package_name, object_name, overload, argument_name, position, in_out, "
                "data_type FROM all_arguments WHERE owner = :owner "
                "AND (package_name = :name OR (package_name IS NULL AND object_name = :name)) "
                "ORDER BY object_name, overload, sequence",
                binds,
                max_rows=500,
            )
            return {
                "schema": reference.schema,
                "name": reference.name,
                "units": units.as_dicts(),
                "arguments": arguments.as_dicts(),
                "truncated": arguments.truncated,
            }

        return await self.run(
            principal, connection_id, mode, "describe_program_unit", work, object=str(reference)
        )

    async def get_object_ddl(
        self,
        principal: Principal,
        connection_id: str,
        mode: CredentialMode,
        schema: str,
        name: str,
        object_type: str,
        *,
        start_line: int = 1,
        max_lines: int = 500,
    ) -> dict[str, Any]:
        reference = _reference(schema, name)
        kind = object_type.strip().upper()
        start_line = max(1, start_line)
        max_lines = max(1, min(max_lines, 1000))

        async def work(context: OperationContext) -> dict[str, Any]:
            _authorize(context.connection, reference)
            if kind in SOURCE_TYPES:
                source = await self._fetch(
                    context,
                    "SELECT line, text FROM all_source WHERE owner = :owner AND name = :name "
                    "AND type = :kind AND line BETWEEN :first AND :last ORDER BY line",
                    {
                        "owner": reference.schema,
                        "name": reference.name,
                        "kind": kind,
                        "first": start_line,
                        "last": start_line + max_lines,
                    },
                    max_rows=max_lines,
                )
                if not source.rows:
                    raise OracleMCPError("OBJECT_NOT_FOUND", "The source is not visible.", 404)
                return {
                    "object_type": kind,
                    "ddl": "".join(str(row[1]) for row in source.rows),
                    "start_line": start_line,
                    "next_start_line": (int(source.rows[-1][0]) + 1 if source.truncated else None),
                    "source": "ALL_SOURCE",
                }
            if kind == "VIEW":
                definition = await self._fetch(
                    context,
                    "SELECT text FROM all_views WHERE owner = :owner AND view_name = :name",
                    {"owner": reference.schema, "name": reference.name},
                )
                if not definition.rows:
                    raise OracleMCPError("OBJECT_NOT_FOUND", "The view is not visible.", 404)
                return {"object_type": kind, "ddl": definition.rows[0][0], "source": "ALL_VIEWS"}
            if kind not in _DDL_TYPES:
                raise ValidationError("The object type does not support DDL retrieval.")
            try:
                ddl = await self._fetch(
                    context,
                    "SELECT DBMS_METADATA.GET_DDL(:kind, :name, :owner) AS ddl FROM dual",
                    {"kind": kind, "name": reference.name, "owner": reference.schema},
                )
            except oracledb.Error as exc:
                raise OracleMCPError(
                    "CAPABILITY_UNAVAILABLE",
                    "Oracle does not let this account extract the DDL; use describe_table.",
                    403,
                ) from exc
            return {"object_type": kind, "ddl": ddl.rows[0][0], "source": "DBMS_METADATA"}

        return await self.run(
            principal, connection_id, mode, "get_object_ddl", work,
            object=str(reference), object_type=kind,
        )  # fmt: skip

    async def inventory(
        self, context: OperationContext, schema: str, object_types: tuple[str, ...]
    ) -> tuple[set[tuple[str, str]], bool]:
        """Object presence for schema comparison; excludes system-generated names."""
        binds: dict[str, Any] = {"owner": schema}
        names = []
        for index, kind in enumerate(object_types):
            names.append(f":k{index}")
            binds[f"k{index}"] = kind
        conditions = [
            "o.owner = :owner",
            f"o.object_type IN ({', '.join(names)})",
            "o.generated = 'N'",
            "o.subobject_name IS NULL",
        ]
        _restricted(context.connection, conditions, binds, "o.owner", "o.object_name")
        rows = await self._fetch(
            context,
            "SELECT o.object_type, o.object_name FROM all_objects o WHERE "  # noqa: S608
            f"{' AND '.join(conditions)} ORDER BY o.object_type, o.object_name",
            binds,
            max_rows=10_000,
        )
        return {(str(row[0]), str(row[1])) for row in rows.rows}, rows.truncated

    async def _constraints(
        self, context: OperationContext, binds: dict[str, Any]
    ) -> list[dict[str, Any]]:
        constraints = await self._fetch(
            context,
            """
            SELECT c.constraint_name, c.constraint_type, c.status, c.generated, c.delete_rule,
                   c.search_condition, r.owner AS ref_owner, r.table_name AS ref_table,
                   c.r_constraint_name
            FROM all_constraints c
            LEFT JOIN all_constraints r
              ON r.owner = c.r_owner AND r.constraint_name = c.r_constraint_name
            WHERE c.owner = :owner AND c.table_name = :name
              AND c.constraint_type IN ('P', 'U', 'R', 'C')
            ORDER BY c.constraint_type, c.constraint_name
            """,
            binds,
        )
        columns = await self._fetch(
            context,
            "SELECT constraint_name, column_name FROM all_cons_columns "
            "WHERE owner = :owner AND table_name = :name ORDER BY constraint_name, position",
            binds,
            max_rows=2000,
        )
        grouped: dict[str, list[str]] = {}
        for constraint, column in columns.rows:
            grouped.setdefault(constraint, []).append(column)
        kinds = {"P": "PRIMARY KEY", "U": "UNIQUE", "R": "FOREIGN KEY", "C": "CHECK"}
        return [
            {
                "name": item["constraint_name"],
                "type": kinds[item["constraint_type"]],
                "columns": grouped.get(item["constraint_name"], []),
                "status": item["status"],
                "generated_name": item["generated"] == "GENERATED NAME",
                "condition": item["search_condition"],
                "references": (
                    f"{item['ref_owner']}.{item['ref_table']}" if item["ref_table"] else None
                ),
                "delete_rule": item["delete_rule"],
            }
            for item in constraints.as_dicts()
        ]

    async def _indexes(
        self, context: OperationContext, binds: dict[str, Any]
    ) -> list[dict[str, Any]]:
        indexes = await self._fetch(
            context,
            "SELECT index_name, index_type, uniqueness, status, generated FROM all_indexes "
            "WHERE table_owner = :owner AND table_name = :name ORDER BY index_name",
            binds,
        )
        columns = await self._fetch(
            context,
            "SELECT index_name, column_name, descend FROM all_ind_columns "
            "WHERE table_owner = :owner AND table_name = :name "
            "ORDER BY index_name, column_position",
            binds,
            max_rows=2000,
        )
        grouped: dict[str, list[str]] = {}
        for index, column, descend in columns.rows:
            grouped.setdefault(index, []).append(f"{column} DESC" if descend == "DESC" else column)
        return [
            {
                "name": item["index_name"],
                "type": item["index_type"],
                "unique": item["uniqueness"] == "UNIQUE",
                "status": item["status"],
                "generated_name": item["generated"] == "Y",
                "columns": grouped.get(item["index_name"], []),
            }
            for item in indexes.as_dicts()
        ]

    async def _fetch(
        self,
        context: OperationContext,
        sql: str,
        binds: dict[str, Any],
        *,
        max_rows: int = 500,
    ) -> RowSet:
        rows = await self._queries.fetch_internal(
            context.oracle, context.connection, sql, binds, max_rows=max_rows
        )
        context.row_count = (context.row_count or 0) + rows.row_count
        return rows


def _column(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": item["column_name"],
        "type": render_type(item),
        "nullable": item["nullable"] == "Y",
        "default": item["data_default"].strip() if item["data_default"] else None,
        "virtual": item["virtual_column"] == "YES",
        "comments": item["comments"],
    }


def render_type(item: dict[str, Any]) -> str:
    """Canonical SQL type text so equivalent dictionary rows compare as equal."""
    kind = str(item["data_type"])
    if kind in {"VARCHAR2", "CHAR"}:
        unit = " CHAR" if item["char_used"] == "C" else " BYTE"
        size = item["char_length"] if item["char_used"] == "C" else item["data_length"]
        return f"{kind}({size}{unit})"
    if kind in {"NVARCHAR2", "NCHAR"}:
        return f"{kind}({item['char_length']})"
    if kind == "RAW":
        return f"RAW({item['data_length']})"
    if kind == "NUMBER":
        precision, scale = item["data_precision"], item["data_scale"]
        if precision is None:
            return "NUMBER" if scale is None else f"NUMBER(*,{scale})"
        return f"NUMBER({precision})" if not int(scale or 0) else f"NUMBER({precision},{scale})"
    if kind == "FLOAT":
        return f"FLOAT({item['data_precision']})"
    return kind


def _reference(schema: str, name: str) -> ObjectRef:
    return ObjectRef(validate_dictionary_name(schema), validate_dictionary_name(name))


def _authorize(connection: DatabaseConnection, reference: ObjectRef) -> None:
    enforce_schema_policy((reference,), connection.allowed_schemas, connection.restricted_objects)


def _schema_condition(
    connection: DatabaseConnection, column: str, requested: str | None = None
) -> tuple[str, dict[str, Any]]:
    allowed = [schema.upper() for schema in connection.allowed_schemas]
    if requested is not None:
        _authorize(connection, ObjectRef(requested, "*"))
        return f"{column} = :owner", {"owner": requested}
    if allowed:
        binds: dict[str, Any] = {f"s{index}": value for index, value in enumerate(allowed)}
        return f"{column} IN ({', '.join(f':{name}' for name in binds)})", binds
    excluded = sorted(ORACLE_MAINTAINED_SCHEMAS | {"PUBLIC"})
    binds = {f"x{index}": value for index, value in enumerate(excluded)}
    return f"{column} NOT IN ({', '.join(f':{name}' for name in binds)})", binds


def _restricted(
    connection: DatabaseConnection,
    conditions: list[str],
    binds: dict[str, Any],
    owner_column: str,
    name_column: str,
) -> None:
    for index, item in enumerate(connection.restricted_objects):
        owner, _, name = item.upper().partition(".")
        binds[f"rn{index}"] = name
        if owner == "*":
            conditions.append(f"{name_column} <> :rn{index}")
        else:
            binds[f"ro{index}"] = owner
            conditions.append(f"NOT ({owner_column} = :ro{index} AND {name_column} = :rn{index})")


def _object_type(value: str) -> str:
    normalized = value.strip().upper().replace("_", " ")
    if normalized not in OBJECT_TYPES:
        raise ValidationError(f"Unsupported object type. Use one of: {', '.join(OBJECT_TYPES)}.")
    return normalized


def _page(limit: int, offset: int) -> tuple[int, int]:
    return max(1, min(limit, _MAX_PAGE)), max(0, min(offset, 100_000))


def _like(pattern: str) -> str:
    """Accept SQL wildcards; a plain word searches anywhere in the name."""
    value = pattern.strip().upper()
    if not value or len(value) > 128 or "\\" in value:
        raise ValidationError("The name pattern is invalid.")
    if "%" in value:
        return value.replace("_", "\\_")
    return f"%{value.replace('_', chr(92) + '_')}%"
