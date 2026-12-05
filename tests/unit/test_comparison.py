from typing import Any

from oracle_mcp.domain.comparison import compare_inventories, compare_tables, propose_migration


def table(columns: list[dict[str, Any]], schema: str = "APP") -> dict[str, Any]:
    return {
        "schema": schema,
        "name": "PEOPLE",
        "columns": columns,
        "constraints": [],
        "indexes": [],
        "triggers": [],
    }


def column(name: str, kind: str, nullable: bool = True, default: str | None = None) -> Any:
    return {"name": name, "type": kind, "nullable": nullable, "default": default, "virtual": False}


def test_identical_tables_have_no_differences() -> None:
    columns = [column("ID", "NUMBER(10)", False)]
    assert compare_tables(table(columns), table(list(columns))).identical


def test_differences_are_reported_by_direction() -> None:
    source = table([column("ID", "NUMBER(10)"), column("EMAIL", "VARCHAR2(200)")])
    target = table([column("ID", "NUMBER(12)"), column("OLD", "DATE")])
    columns = compare_tables(source, target).sections["columns"]
    assert columns["only_in_source"] == ["EMAIL"]
    assert columns["only_in_target"] == ["OLD"]
    assert [item["name"] for item in columns["different"]] == ["ID"]


def test_proposal_is_additive_and_never_drops() -> None:
    source = table([column("EMAIL", "VARCHAR2(200)")])
    target = table([column("OLD", "DATE")])
    statements = propose_migration(compare_tables(source, target), source)
    runnable = [line for line in statements if not line.lstrip().startswith("--")]
    assert any("ADD" in line and "EMAIL" in line for line in runnable)
    assert not any("DROP" in line.upper() for line in runnable)


def test_inventory_comparison() -> None:
    result = compare_inventories({("TABLE", "A"), ("VIEW", "B")}, {("TABLE", "A")})
    assert result["only_in_source"] == [{"object_type": "VIEW", "name": "B"}]
    assert result["only_in_target"] == []
