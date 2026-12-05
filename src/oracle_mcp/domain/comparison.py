"""Pure structural comparison of Oracle metadata snapshots."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from oracle_mcp.domain.errors import ValidationError
from oracle_mcp.domain.sql import validate_identifier

NON_EXECUTED_NOTICE = "-- PROPOSAL ONLY. Review and use the approved change workflow.\n"


@dataclass(slots=True)
class TableDiff:
    schema_source: str
    schema_target: str
    name: str
    sections: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def identical(self) -> bool:
        return all(
            not section["only_in_source"]
            and not section["only_in_target"]
            and not section["different"]
            for section in self.sections.values()
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "object": self.name,
            "source_schema": self.schema_source,
            "target_schema": self.schema_target,
            "identical": self.identical,
            "differences": self.sections,
        }


def compare_tables(source: dict[str, Any], target: dict[str, Any]) -> TableDiff:
    diff = TableDiff(source["schema"], target["schema"], source["name"])
    diff.sections["columns"] = _compare(
        {item["name"]: _column_facts(item) for item in source.get("columns", [])},
        {item["name"]: _column_facts(item) for item in target.get("columns", [])},
    )
    diff.sections["constraints"] = _compare(_constraints(source), _constraints(target))
    diff.sections["indexes"] = _compare(_indexes(source), _indexes(target))
    diff.sections["triggers"] = _compare(
        {item["trigger_name"]: _trigger_facts(item) for item in source.get("triggers", [])},
        {item["trigger_name"]: _trigger_facts(item) for item in target.get("triggers", [])},
    )
    return diff


def compare_inventories(
    source: set[tuple[str, str]], target: set[tuple[str, str]]
) -> dict[str, list[dict[str, str]]]:
    def render(items: set[tuple[str, str]]) -> list[dict[str, str]]:
        return [{"object_type": kind, "name": name} for kind, name in sorted(items)]

    return {
        "only_in_source": render(source - target),
        "only_in_target": render(target - source),
        "in_both": render(source & target),
    }


def propose_migration(diff: TableDiff, source: dict[str, Any]) -> list[str]:
    """Additive statements that would bring the target closer to the source.

    Destructive differences are reported as comments: dropping or narrowing is a
    human decision and is never proposed as runnable SQL.
    """
    table = f"{_quoted(diff.schema_target)}.{_quoted(diff.name)}"
    statements: list[str] = []
    columns = {item["name"]: item for item in source.get("columns", [])}
    for name in diff.sections["columns"]["only_in_source"]:
        item = columns[name]
        if item.get("virtual"):
            statements.append(f"-- {name}: virtual column; define it manually.")
            continue
        default = f" DEFAULT {item['default']}" if item["default"] else ""
        nullable = "" if item["nullable"] else " NOT NULL"
        statements.append(
            f"ALTER TABLE {table} ADD ({_quoted(name)} {item['type']}{default}{nullable})"
        )
        if not item["nullable"] and not item["default"]:
            statements.append(
                f"-- {name}: NOT NULL sin DEFAULT falla si la tabla destino tiene filas."
            )
    for name in diff.sections["columns"]["only_in_target"]:
        statements.append(f"-- {name}: solo existe en el destino; no se propone eliminarla.")
    for change in diff.sections["columns"]["different"]:
        name, before, after = change["name"], change["target"], change["source"]
        if before["type"] != after["type"]:
            statements.append(f"ALTER TABLE {table} MODIFY ({_quoted(name)} {after['type']})")
            statements.append(
                f"-- {name}: {before['type']} -> {after['type']}; check for data loss."
            )
        if before["nullable"] != after["nullable"]:
            statements.append(
                f"-- {name}: nulabilidad distinta "
                f"(origen {_nullable(after)}, destino {_nullable(before)})."
            )
        if before["default"] != after["default"]:
            statements.append(f"-- {name}: DEFAULT distinto; review manualmente.")
    for section in ("constraints", "indexes", "triggers"):
        for kind, label in (
            ("only_in_source", "falta en el destino"),
            ("only_in_target", "solo existe en el destino"),
        ):
            for name in diff.sections[section][kind]:
                statements.append(f"-- {section}: {name} {label}.")
        for change in diff.sections[section]["different"]:
            statements.append(f"-- {section}: {change['name']} difiere.")
    return statements


def _compare(source: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    return {
        "only_in_source": sorted(source.keys() - target.keys()),
        "only_in_target": sorted(target.keys() - source.keys()),
        "different": [
            {"name": name, "source": source[name], "target": target[name]}
            for name in sorted(source.keys() & target.keys())
            if source[name] != target[name]
        ],
    }


def _column_facts(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": item["type"],
        "nullable": item["nullable"],
        "default": _normalize_expression(item.get("default")),
        "virtual": item.get("virtual", False),
    }


def _constraints(table: dict[str, Any]) -> dict[str, Any]:
    """System-generated names are compared by structure because they always differ."""
    facts: dict[str, Any] = {}
    for item in table.get("constraints", []):
        condition = _normalize_expression(item.get("condition"))
        if item["type"] == "CHECK" and item["generated_name"] and condition:
            if condition.endswith("IS NOT NULL"):
                continue
        references = item.get("references")
        fact = {
            "type": item["type"],
            "columns": item["columns"],
            "condition": condition,
            # Only the referenced table matters; schemas may differ by environment.
            "references": references.split(".", 1)[1] if references else None,
            "delete_rule": item.get("delete_rule"),
            "status": item.get("status"),
        }
        facts[_key(item, fact, condition)] = fact
    return facts


def _indexes(table: dict[str, Any]) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    for item in table.get("indexes", []):
        fact = {"type": item["type"], "unique": item["unique"], "columns": item["columns"]}
        facts[_key(item, fact, None)] = fact
    return facts


def _key(item: dict[str, Any], fact: dict[str, Any], condition: str | None) -> str:
    if not item.get("generated_name"):
        return str(item["name"])
    return f"<{fact['type']} ({', '.join(fact['columns']) or condition})>"


def _trigger_facts(item: dict[str, Any]) -> dict[str, Any]:
    return {key: item.get(key) for key in ("trigger_type", "triggering_event", "status")}


def _normalize_expression(value: str | None) -> str | None:
    if value is None:
        return None
    collapsed = re.sub(r"\s+", " ", value).strip().rstrip(";").strip()
    return None if collapsed.upper() in {"", "NULL"} else collapsed


def _nullable(item: dict[str, Any]) -> str:
    return "NULL" if item["nullable"] else "NOT NULL"


def _quoted(name: str) -> str:
    try:
        if validate_identifier(name) == name:
            return name
    except ValidationError:
        return '"' + name.replace('"', "") + '"'
    return '"' + name.replace('"', "") + '"'
