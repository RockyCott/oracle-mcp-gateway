from __future__ import annotations

from typing import Any

from oracle_mcp.application.authorization import Capability
from oracle_mcp.application.metadata_service import MetadataService
from oracle_mcp.application.operations import OperationContext, OracleOperations
from oracle_mcp.domain.comparison import (
    NON_EXECUTED_NOTICE,
    TableDiff,
    compare_inventories,
    compare_tables,
    propose_migration,
)
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.errors import OracleMCPError, ValidationError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.domain.sql import ObjectRef, enforce_schema_policy, validate_dictionary_name

ALL_SECTIONS = frozenset({"columns", "constraints", "indexes", "triggers"})
COMPARABLE_TYPES = (
    "TABLE", "VIEW", "INDEX", "SEQUENCE", "SYNONYM", "TRIGGER", "PROCEDURE", "FUNCTION", "PACKAGE",
)  # fmt: skip
_LIMITATIONS = [
    "The comparison covers objects visible to each Oracle account.",
    "The comparison excludes data, grants, partitions and storage settings.",
    "The comparison checks whether views and PL/SQL units exist.",
]


class ComparisonService:
    """Read-only structural comparison; each side authorizes and resolves on its own."""

    def __init__(self, operations: OracleOperations, metadata: MetadataService) -> None:
        self._operations = operations
        self._metadata = metadata

    async def compare_schemas(
        self,
        principal: Principal,
        source: str,
        target: str,
        source_schema: str,
        target_schema: str,
        source_mode: CredentialMode,
        target_mode: CredentialMode,
        object_types: list[str] | None = None,
    ) -> dict[str, Any]:
        kinds = tuple(item.strip().upper() for item in object_types or COMPARABLE_TYPES)
        if not set(kinds) <= set(COMPARABLE_TYPES):
            raise ValidationError(f"Comparable types: {', '.join(COMPARABLE_TYPES)}.")
        left, left_meta = await self._inventory(
            principal, source, source_schema, source_mode, kinds
        )
        right, right_meta = await self._inventory(
            principal, target, target_schema, target_mode, kinds
        )
        result = compare_inventories(left[0], right[0])
        shared = result.pop("in_both")
        return {
            "status": "success",
            "source": left_meta,
            "target": right_meta,
            "data": {
                **result,
                "common_object_count": len(shared),
                "truncated": left[1] or right[1],
                "limitations": _LIMITATIONS,
            },
        }

    async def compare_tables(
        self,
        principal: Principal,
        source: str,
        target: str,
        source_schema: str,
        target_schema: str,
        tables: list[str],
        source_mode: CredentialMode,
        target_mode: CredentialMode,
    ) -> dict[str, Any]:
        compared = await self._compare(
            principal, source, target, source_schema, target_schema, tables, source_mode,
            target_mode,
        )  # fmt: skip
        return {
            "status": "success",
            "source": compared["source"],
            "target": compared["target"],
            "data": {
                "tables": [
                    {**item["diff"].as_dict()} if item["diff"] else item["presence"]
                    for item in compared["items"]
                ],
                "limitations": _LIMITATIONS,
            },
        }

    async def generate_schema_diff(
        self,
        principal: Principal,
        source: str,
        target: str,
        source_schema: str,
        target_schema: str,
        tables: list[str],
        source_mode: CredentialMode,
        target_mode: CredentialMode,
    ) -> dict[str, Any]:
        compared = await self._compare(
            principal, source, target, source_schema, target_schema, tables, source_mode,
            target_mode,
        )  # fmt: skip
        proposals = []
        for item in compared["items"]:
            diff: TableDiff | None = item["diff"]
            if diff is None:
                statements = [f"-- {item['presence']['object']}: {item['presence']['presence']}"]
            else:
                statements = propose_migration(diff, item["source_table"])
            proposals.append({"object": item["name"], "statements": statements})
        script = NON_EXECUTED_NOTICE + "\n".join(
            statement if statement.startswith("--") else f"{statement};"
            for proposal in proposals
            for statement in proposal["statements"]
        )
        return {
            "status": "success",
            "executed": False,
            "source": compared["source"],
            "target": compared["target"],
            "data": {"proposals": proposals, "script": script, "limitations": _LIMITATIONS},
        }

    async def _compare(
        self,
        principal: Principal,
        source: str,
        target: str,
        source_schema: str,
        target_schema: str,
        tables: list[str],
        source_mode: CredentialMode,
        target_mode: CredentialMode,
    ) -> dict[str, Any]:
        if not 1 <= len(tables) <= 20:
            raise ValidationError("Compare between 1 and 20 tables per call.")
        names = [validate_dictionary_name(name) for name in tables]
        left, left_meta = await self._describe(principal, source, source_schema, names, source_mode)
        right, right_meta = await self._describe(
            principal, target, target_schema, names, target_mode
        )
        items: list[dict[str, Any]] = []
        for name in names:
            if left[name] is not None and right[name] is not None:
                diff = compare_tables(left[name], right[name])
                items.append({"name": name, "diff": diff, "source_table": left[name]})
                continue
            presence = (
                "missing_in_both"
                if left[name] is None and right[name] is None
                else "only_in_source"
                if right[name] is None
                else "only_in_target"
            )
            items.append(
                {"name": name, "diff": None, "presence": {"object": name, "presence": presence}}
            )
        return {"source": left_meta, "target": right_meta, "items": items}

    async def _describe(
        self, principal: Principal, connection: str, schema: str, names: list[str],
        mode: CredentialMode,
    ) -> tuple[dict[str, Any], dict[str, Any]]:  # fmt: skip
        owner = validate_dictionary_name(schema)

        async def work(context: OperationContext) -> dict[str, Any]:
            found: dict[str, Any] = {}
            for name in names:
                reference = ObjectRef(owner, name)
                enforce_schema_policy(
                    (reference,),
                    context.connection.allowed_schemas,
                    context.connection.restricted_objects,
                )
                try:
                    found[name] = await self._metadata.describe(context, reference, ALL_SECTIONS)
                except OracleMCPError as exc:
                    if exc.code != "OBJECT_NOT_FOUND":
                        raise
                    found[name] = None
            return found

        outcome = await self._operations.run(
            principal, connection, mode, Capability.METADATA_READ, "comparison.tables", work,
            operation="COMPARE", details={"schema": owner, "objects": names},
        )  # fmt: skip
        return outcome.value, {**outcome.envelope(), "schema": owner}

    async def _inventory(
        self, principal: Principal, connection: str, schema: str, mode: CredentialMode,
        kinds: tuple[str, ...],
    ) -> tuple[tuple[set[tuple[str, str]], bool], dict[str, Any]]:  # fmt: skip
        owner = validate_dictionary_name(schema)

        async def work(context: OperationContext) -> tuple[set[tuple[str, str]], bool]:
            enforce_schema_policy(
                (ObjectRef(owner, "*"),),
                context.connection.allowed_schemas,
                context.connection.restricted_objects,
            )
            return await self._metadata.inventory(context, owner, kinds)

        outcome = await self._operations.run(
            principal, connection, mode, Capability.METADATA_READ, "comparison.schemas", work,
            operation="COMPARE", details={"schema": owner},
        )  # fmt: skip
        return outcome.value, {**outcome.envelope(), "schema": owner}
