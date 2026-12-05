from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, cast

from sqlglot import exp, parse
from sqlglot.errors import SqlglotError

from oracle_mcp.domain.errors import OracleMCPError, ValidationError
from oracle_mcp.domain.sql_functions import (
    ALLOWED_FUNCTIONS,
    DATA_TYPES,
    ORACLE_MAINTAINED_SCHEMAS,
    PSEUDO_COLUMNS,
    STRUCTURAL_WORDS,
)
from oracle_mcp.domain.sql_lexer import Token, TokenKind, strip_comments, tokenize

# Included in approval fingerprints: changing the policy invalidates approvals.
POLICY_VERSION = "2026-12-1"


class Operation(StrEnum):
    SELECT = "SELECT"
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"
    MERGE = "MERGE"
    CREATE = "CREATE"
    ALTER = "ALTER"
    DROP = "DROP"
    TRUNCATE = "TRUNCATE"
    GRANT = "GRANT"
    REVOKE = "REVOKE"
    PLSQL = "PLSQL"
    CALL = "CALL"
    SESSION = "SESSION"
    TRANSACTION = "TRANSACTION"


DML_OPERATIONS = frozenset({Operation.INSERT, Operation.UPDATE, Operation.DELETE, Operation.MERGE})


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True, slots=True, order=True)
class ObjectRef:
    schema: str | None
    name: str

    def __str__(self) -> str:
        return f"{self.schema}.{self.name}" if self.schema else self.name


@dataclass(frozen=True, slots=True)
class SQLAnalysis:
    operation: Operation
    canonical_sql: str
    executable_sql: str
    schemas: tuple[str, ...]
    objects: tuple[str, ...]
    references: tuple[ObjectRef, ...]
    bare_columns: tuple[str, ...]
    has_where: bool | None
    read_only: bool


@dataclass(frozen=True, slots=True)
class ChangeAnalysis:
    operation: Operation
    executable_sql: str
    target: ObjectRef
    references: tuple[ObjectRef, ...]
    bare_columns: tuple[str, ...]
    is_ddl: bool
    risk: RiskLevel
    estimate_sql: str | None
    warnings: tuple[str, ...]


_SIMPLE_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]{0,127}$")
_DANGEROUS_PREFIXES = ("DBMS_", "UTL_", "APEX_", "OWA_", "SYS_CONTEXT", "HTTPURITYPE", "DBURITYPE")
_FORBIDDEN_WORDS = frozenset({"MODEL", "XMLTABLE", "JSON_TABLE", "CONTAINERS", "SHARDS"})
_DDL_PATTERN = re.compile(r"^\s*(CREATE|ALTER)\b", re.IGNORECASE)


def validate_identifier(identifier: str) -> str:
    if not _SIMPLE_IDENTIFIER.fullmatch(identifier):
        raise ValidationError("Unsafe or unsupported Oracle identifier.")
    return identifier.upper()


def validate_dictionary_name(identifier: str) -> str:
    """Normalize a user-supplied object name exactly as Oracle's dictionary stores it."""
    value = identifier.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        inner = value[1:-1]
        if not inner or '"' in inner or "\x00" in inner or len(inner) > 128:
            raise ValidationError("Unsafe or unsupported Oracle identifier.")
        return inner
    return validate_identifier(value)


class SQLValidator:
    def __init__(self, *, max_sql_bytes: int = 100_000) -> None:
        self.max_sql_bytes = max_sql_bytes

    def analyze(self, sql: str, *, read_only: bool = False) -> SQLAnalysis:
        stripped, tokens = self._prepare(sql)
        expression = self._parse(stripped)
        operation = self._classify(expression)
        if read_only and operation is not Operation.SELECT:
            raise ValidationError("The read-only query tool accepts SELECT statements only.")
        self._reject_dangerous_tokens(tokens, allow_nextval=operation is Operation.INSERT)
        self._validate_calls(tokens, expression, ddl=False)
        if operation is Operation.SELECT:
            self._validate_select(expression)
        self._validate_column_qualifiers(expression)

        references = _table_references(expression)
        has_where: bool | None = None
        if operation in {Operation.UPDATE, Operation.DELETE}:
            has_where = expression.args.get("where") is not None
            if not has_where:
                raise ValidationError("UPDATE and DELETE require a WHERE clause.")

        return SQLAnalysis(
            operation=operation,
            canonical_sql=expression.sql(dialect="oracle", comments=False),
            executable_sql=stripped,
            schemas=tuple(sorted({ref.schema for ref in references if ref.schema})),
            objects=tuple(sorted({ref.name for ref in references})),
            references=references,
            bare_columns=_bare_columns(expression),
            has_where=has_where,
            read_only=operation is Operation.SELECT,
        )

    def analyze_change(self, sql: str) -> ChangeAnalysis:
        """Classify one statement against the explicit mutation matrix."""
        stripped, tokens = self._prepare(sql)
        if _DDL_PATTERN.match(stripped):
            return self._analyze_ddl(stripped, tokens)
        analysis = self.analyze(sql)
        if analysis.operation not in DML_OPERATIONS:
            raise ValidationError("This statement type is not a supported change operation.")
        expression = self._parse(stripped)
        target = _dml_target(expression)
        warnings: list[str] = []
        estimate: str | None = None
        risk = RiskLevel.MEDIUM
        if analysis.operation is Operation.INSERT:
            risk = RiskLevel.LOW if expression.find(exp.Select) is None else RiskLevel.MEDIUM
        elif analysis.operation in {Operation.UPDATE, Operation.DELETE}:
            risk = RiskLevel.HIGH if analysis.operation is Operation.DELETE else RiskLevel.MEDIUM
            estimate = _estimate_sql(expression)
            if _trivial_where(expression):
                risk = RiskLevel.HIGH
                warnings.append("The WHERE clause contains no column predicate.")
        else:
            risk = RiskLevel.HIGH
        return ChangeAnalysis(
            operation=analysis.operation,
            executable_sql=stripped,
            target=target,
            references=analysis.references,
            bare_columns=analysis.bare_columns,
            is_ddl=False,
            risk=risk,
            estimate_sql=estimate,
            warnings=tuple(warnings),
        )

    def _prepare(self, sql: str) -> tuple[str, list[Token]]:
        if not sql.strip():
            raise ValidationError("SQL statement is empty.")
        if len(sql.encode("utf-8")) > self.max_sql_bytes:
            raise ValidationError("SQL statement exceeds the configured size limit.")
        stripped = strip_comments(sql)
        if not stripped:
            raise ValidationError("SQL statement is empty.")
        tokens = tokenize(stripped)
        if any(token.kind is TokenKind.SYMBOL and token.text == ";" for token in tokens[:-1]):
            raise ValidationError("Exactly one SQL statement is required.")
        if tokens[-1].kind is TokenKind.SYMBOL and tokens[-1].text == ";":
            stripped = stripped.rstrip().removesuffix(";").rstrip()
            tokens = tokens[:-1]
        if not tokens:
            raise ValidationError("SQL statement is empty.")
        return stripped, tokens

    @staticmethod
    def _parse(sql: str) -> exp.Expression:
        try:
            statements = parse(sql, read="oracle")
        except (SqlglotError, RecursionError) as exc:
            raise ValidationError("SQL could not be parsed safely.") from exc
        if len(statements) != 1 or statements[0] is None:
            raise ValidationError("Exactly one SQL statement is required.")
        expression = cast(exp.Expression, statements[0])
        if isinstance(expression, (exp.Command, exp.Execute)):
            raise ValidationError("Commands and procedure calls are disabled by default.")
        return expression

    @staticmethod
    def _classify(expression: exp.Expression) -> Operation:
        mapping: tuple[tuple[type[exp.Expression], Operation], ...] = (
            (exp.Select, Operation.SELECT),
            (exp.SetOperation, Operation.SELECT),
            (exp.Insert, Operation.INSERT),
            (exp.Update, Operation.UPDATE),
            (exp.Delete, Operation.DELETE),
            (exp.Merge, Operation.MERGE),
            (exp.Create, Operation.CREATE),
            (exp.Alter, Operation.ALTER),
            (exp.Drop, Operation.DROP),
            (exp.TruncateTable, Operation.TRUNCATE),
            (exp.Commit, Operation.TRANSACTION),
            (exp.Rollback, Operation.TRANSACTION),
            (exp.Transaction, Operation.TRANSACTION),
        )
        for expression_type, operation in mapping:
            if isinstance(expression, expression_type):
                return operation
        raise ValidationError("Unsupported or ambiguous Oracle SQL syntax.")

    @staticmethod
    def _validate_select(expression: exp.Expression) -> None:
        if expression.find(exp.Lock):
            raise ValidationError("SELECT locking clauses are forbidden in read-only queries.")
        if expression.find(exp.Into):
            raise ValidationError("SELECT INTO is forbidden in read-only queries.")
        if expression.find(exp.Anonymous):
            raise ValidationError(
                "Unrecognized or user-defined functions are forbidden in read-only queries."
            )
        if expression.find(exp.Insert, exp.Update, exp.Delete, exp.Merge, exp.Command):
            raise ValidationError("Data modification is forbidden in read-only queries.")

    @staticmethod
    def _reject_dangerous_tokens(tokens: list[Token], *, allow_nextval: bool) -> None:
        for index, token in enumerate(tokens):
            if token.kind is TokenKind.SYMBOL:
                if token.text == "@":
                    raise ValidationError("Database links are forbidden.")
                if token.text in {"{", "}", "\\", "`"}:
                    raise ValidationError("Unsupported characters in SQL.")
                continue
            if not token.is_identifier:
                continue
            name = token.name.upper()
            following = tokens[index + 1] if index + 1 < len(tokens) else None
            if name.startswith(_DANGEROUS_PREFIXES):
                raise ValidationError("Access to dangerous Oracle packages is forbidden.")
            if name in {"NEXTVAL", "CURRVAL"} and not (allow_nextval and name == "NEXTVAL"):
                raise ValidationError("Sequence NEXTVAL and CURRVAL are forbidden here.")
            if token.kind is TokenKind.WORD:
                if name in _FORBIDDEN_WORDS and following and following.text == "(":
                    raise ValidationError(f"{name} is not supported by policy.")
                if name == "MODEL":
                    raise ValidationError("The MODEL clause is not supported by policy.")
                if (
                    name == "WITH"
                    and following is not None
                    and following.name.upper() in {"FUNCTION", "PROCEDURE"}
                ):
                    raise ValidationError("Inline PL/SQL declarations are forbidden.")

    @staticmethod
    def _validate_calls(tokens: list[Token], expression: exp.Expression, *, ddl: bool) -> None:
        for index in range(len(tokens) - 1):
            token, following = tokens[index], tokens[index + 1]
            if following.kind is not TokenKind.SYMBOL or following.text != "(":
                continue
            if not token.is_identifier:
                continue
            if _is_outer_join_marker(tokens, index + 1):
                continue
            previous = _previous_structural(tokens, index)
            if previous in {"INTO", "REFERENCES"} or (ddl and previous in {"TABLE", "ON", "VIEW"}):
                continue
            dotted = index > 0 and tokens[index - 1].text == "."
            if dotted:
                raise ValidationError("Package or user-defined functions are forbidden.")
            if token.kind is TokenKind.WORD:
                name = token.name
                if name in ALLOWED_FUNCTIONS or name in STRUCTURAL_WORDS:
                    continue
                if (name in DATA_TYPES and (ddl or _inside_cast(tokens, index))) or (
                    ddl and name == "CONSTRAINT"
                ):
                    continue
                if name == "INTERVAL" or _is_interval_precision(tokens, index):
                    continue
            if _is_cte_declaration(tokens, index):
                continue
            raise ValidationError(
                "Unrecognized or user-defined functions are forbidden: "
                "only documented Oracle built-ins are allowed."
            )
        del expression

    @staticmethod
    def _validate_column_qualifiers(expression: exp.Expression) -> None:
        """A dotted name must start at a known row source, never at a package."""
        known: set[str] = set()
        for table in expression.find_all(exp.Table):
            known.add(table.name.upper())
            if table.alias:
                known.add(table.alias.upper())
        for aliased in expression.find_all(exp.Subquery, exp.CTE, exp.Pivot, exp.Lateral):
            if aliased.alias:
                known.add(aliased.alias.upper())
        if isinstance(expression, exp.Merge):
            for alias in expression.find_all(exp.TableAlias):
                known.add(alias.name.upper())
        for column in expression.find_all(exp.Column):
            if column.name.upper() in {"NEXTVAL"}:
                continue
            if column.args.get("catalog"):
                raise ValidationError("Over-qualified column references are forbidden.")
            qualifier = column.table
            if qualifier and qualifier.upper() not in known:
                raise ValidationError(
                    "A qualified name does not resolve to a table or alias in the statement."
                )
            schema = column.args.get("db")
            if schema is not None and not any(
                table.db.upper() == column.db.upper()
                for table in expression.find_all(exp.Table)
                if table.name.upper() == qualifier.upper()
            ):
                raise ValidationError(
                    "A qualified name does not resolve to a table in the statement."
                )
        for dot in expression.find_all(exp.Dot):
            raise ValidationError(f"Unsupported member access: {type(dot).__name__}.")

    def _analyze_ddl(self, sql: str, tokens: list[Token]) -> ChangeAnalysis:
        self._reject_dangerous_tokens(tokens, allow_nextval=False)
        words = [token.name for token in tokens]
        forbidden = {
            "DROP", "RENAME", "TRUNCATE", "GRANT", "REVOKE", "USER", "ROLE", "PROFILE", "SYSTEM",
            "SESSION", "DATABASE", "TABLESPACE", "DIRECTORY", "LIBRARY", "JAVA", "TRIGGER",
            "PROCEDURE", "FUNCTION", "PACKAGE", "TYPE", "LINK", "SYNONYM", "EXTERNAL", "EXCHANGE",
            "MOVE", "SHRINK", "PARTITION", "DISABLE", "ENABLE", "PURGE", "IDENTIFIED",
            "ORGANIZATION", "AUTHID", "BEGIN", "DECLARE", "EDITIONABLE", "PUBLIC", "FORCE",
            "QUOTA", "FLASHBACK", "ALTERNATE", "ROW", "COMPUTE",
        }  # fmt: skip
        present = {token.name for token in tokens if token.kind is TokenKind.WORD} & forbidden
        if present:
            raise ValidationError(
                "The DDL statement contains operations that require a separate administrative "
                f"workflow: {', '.join(sorted(present))}."
            )
        warnings = ["Oracle DDL commits implicitly and cannot be rolled back."]
        if words[:2] == ["CREATE", "TABLE"]:
            target, position = _qualified_target(tokens, 2)
            if "SELECT" in words:
                raise ValidationError("CREATE TABLE AS SELECT is not supported.")
            if position >= len(tokens) or tokens[position].text != "(":
                raise ValidationError("CREATE TABLE requires an explicit column list.")
            operation, risk = Operation.CREATE, RiskLevel.LOW
        elif words[:2] == ["CREATE", "SEQUENCE"]:
            target, _ = _qualified_target(tokens, 2)
            operation, risk = Operation.CREATE, RiskLevel.LOW
        elif words[:2] == ["CREATE", "INDEX"] or words[:3] == ["CREATE", "UNIQUE", "INDEX"]:
            start = 2 if words[1] == "INDEX" else 3
            index_ref, position = _qualified_target(tokens, start)
            if position >= len(tokens) or tokens[position].name != "ON":
                raise ValidationError("CREATE INDEX requires an ON clause.")
            target, position = _qualified_target(tokens, position + 1)
            if index_ref.schema != target.schema:
                raise ValidationError("An index must be created in the schema of its table.")
            if position >= len(tokens) or tokens[position].text != "(":
                raise ValidationError("CREATE INDEX requires a column list.")
            operation, risk = Operation.CREATE, RiskLevel.MEDIUM
            warnings.append("Index creation can block writes on the table unless ONLINE is used.")
        elif words[:2] == ["CREATE", "VIEW"] or words[:4] == ["CREATE", "OR", "REPLACE", "VIEW"]:
            start = 2 if words[1] == "VIEW" else 4
            target, position = _qualified_target(tokens, start)
            if position >= len(tokens) or tokens[position].name != "AS":
                raise ValidationError("CREATE VIEW requires an AS clause without a column list.")
            body = re.search(r"\bAS\b(.*)$", sql, re.IGNORECASE | re.DOTALL)
            if body is None:
                raise ValidationError("CREATE VIEW requires a query.")
            inner = self.analyze(body.group(1), read_only=True)
            return ChangeAnalysis(
                operation=Operation.CREATE,
                executable_sql=sql,
                target=target,
                references=inner.references,
                bare_columns=inner.bare_columns,
                is_ddl=True,
                risk=RiskLevel.MEDIUM if start == 2 else RiskLevel.HIGH,
                estimate_sql=None,
                warnings=tuple(warnings),
            )
        elif words[:2] == ["ALTER", "TABLE"]:
            target, position = _qualified_target(tokens, 2)
            if position >= len(tokens) or tokens[position].name not in {"ADD", "MODIFY"}:
                raise ValidationError("Only ALTER TABLE ADD and MODIFY are supported.")
            # Only the first clause may open an action: reject chained actions.
            actions = [
                token.name
                for token in tokens[position:]
                if token.kind is TokenKind.WORD and token.name in {"ADD", "MODIFY", "SET"}
            ]
            if len(actions) != 1:
                raise ValidationError("Exactly one ALTER TABLE action is supported per change.")
            operation = Operation.ALTER
            risk = RiskLevel.HIGH if actions[0] == "MODIFY" else RiskLevel.MEDIUM
        else:
            raise ValidationError("This DDL statement is not in the supported change matrix.")
        if "SELECT" in words:
            raise ValidationError("Subqueries are not supported in this DDL statement.")
        self._validate_calls(tokens, exp.Null(), ddl=True)
        return ChangeAnalysis(
            operation=operation,
            executable_sql=sql,
            target=target,
            references=(target, *_references_clause(tokens)),
            bare_columns=(),
            is_ddl=True,
            risk=risk,
            estimate_sql=None,
            warnings=tuple(warnings),
        )


def enforce_schema_policy(
    references: tuple[ObjectRef, ...],
    allowed_schemas: list[str],
    restricted_objects: list[str],
) -> None:
    """Static schema policy. Unqualified names are resolved later inside Oracle."""
    allowed = {schema.upper() for schema in allowed_schemas}
    restricted = {item.upper() for item in restricted_objects}
    for ref in references:
        if str(ref).upper() in restricted or any(
            item.startswith("*.") and item[2:] == ref.name.upper() for item in restricted
        ):
            raise OracleMCPError("OPERATION_FORBIDDEN", "The object is restricted by policy.", 403)
        if ref.schema is None:
            continue
        schema = ref.schema.upper()
        if schema == "SYS" and ref.name == "DUAL":
            continue
        if allowed and schema not in allowed:
            raise OracleMCPError(
                "OPERATION_FORBIDDEN", "The query references a schema outside policy.", 403
            )
        if schema in ORACLE_MAINTAINED_SCHEMAS and schema not in allowed:
            raise OracleMCPError(
                "OPERATION_FORBIDDEN", "Oracle-maintained schemas are not exposed.", 403
            )


def operation_fingerprint(
    *,
    connection_id: str,
    credential_binding_id: str,
    credential_version: int,
    canonical_sql: str,
    bind_parameters: dict[str, Any],
    policy_version: str,
    requester: str = "",
    connection_version: str = "",
    max_affected_rows: int | None = None,
) -> str:
    payload = {
        "bind_parameters": bind_parameters,
        "canonical_sql": canonical_sql,
        "connection_id": connection_id,
        "connection_version": connection_version,
        "credential_binding_id": credential_binding_id,
        "credential_version": credential_version,
        "max_affected_rows": max_affected_rows,
        "policy_version": policy_version,
        "requester": requester,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def sql_fingerprint(sql: str) -> str:
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def _identifier_name(identifier: object) -> str:
    if isinstance(identifier, exp.Identifier):
        return str(identifier.this) if identifier.quoted else str(identifier.this).upper()
    return str(identifier).upper()


def _table_references(expression: exp.Expression) -> tuple[ObjectRef, ...]:
    cte_names = {cte.alias.upper() for cte in expression.find_all(exp.CTE)}
    references: set[ObjectRef] = set()
    for table in expression.find_all(exp.Table):
        if table.args.get("catalog"):
            raise ValidationError("Database links and catalogs are forbidden.")
        identifier = table.this
        if not isinstance(identifier, exp.Identifier):
            raise ValidationError("Table functions are forbidden.")
        name = _identifier_name(identifier)
        schema = _identifier_name(table.args["db"]) if table.args.get("db") else None
        for value in (name, schema):
            if value is not None and (not value or '"' in value or len(value) > 128):
                raise ValidationError("Unsafe or unsupported Oracle identifier.")
        if schema is None and name.upper() in cte_names:
            # Oracle scopes CTE names over schema objects only where visible; a CTE
            # that shares its name with a real object is ambiguous, so keep both.
            if _cte_is_self_shadowing(expression, name):
                references.add(ObjectRef(None, name))
            continue
        references.add(ObjectRef(schema, name))
    return tuple(sorted(references, key=str))


def _cte_is_self_shadowing(expression: exp.Expression, name: str) -> bool:
    """True when the CTE name is also read where that CTE is not in scope."""
    for cte in expression.find_all(exp.CTE):
        if cte.alias.upper() != name.upper():
            continue
        with_clause = cte.parent
        owner = with_clause.parent if with_clause is not None else None
        if owner is None or owner is not expression:
            return True
        siblings = list(with_clause.expressions) if with_clause is not None else []
        for sibling in siblings[: siblings.index(cte) + 1]:
            if any(
                table.name.upper() == name.upper() and not table.db
                for table in sibling.this.find_all(exp.Table)
            ):
                return True
    return False


def _bare_columns(expression: exp.Expression) -> tuple[str, ...]:
    """Unqualified names that Oracle could resolve as parameterless functions."""
    names = {
        _identifier_name(column.this)
        for column in expression.find_all(exp.Column)
        if not column.table and isinstance(column.this, exp.Identifier)
    }
    return tuple(sorted(name for name in names if name.upper() not in PSEUDO_COLUMNS))


def _dml_target(expression: exp.Expression) -> ObjectRef:
    target = expression.this
    if isinstance(target, exp.Schema):
        target = target.this
    if not isinstance(target, exp.Table) or not isinstance(target.this, exp.Identifier):
        raise ValidationError("The change target must be a single table.")
    if not target.args.get("db"):
        raise ValidationError("Changes must qualify the target table with its schema.")
    return ObjectRef(_identifier_name(target.args["db"]), _identifier_name(target.this))


def _estimate_sql(expression: exp.Expression) -> str | None:
    where = expression.args.get("where")
    if where is None or not isinstance(expression.this, exp.Table):
        return None
    table = expression.this.sql(dialect="oracle", comments=False)
    predicate = where.this.sql(dialect="oracle", comments=False)
    return (
        "SELECT COUNT(*) AS AFFECTED_ROWS FROM (SELECT 1 AS MARKER "  # noqa: S608
        f"FROM {table} WHERE ({predicate}) AND ROWNUM <= 10001)"
    )


def _trivial_where(expression: exp.Expression) -> bool:
    where = expression.args.get("where")
    return where is not None and where.find(exp.Column) is None


def _qualified_target(tokens: list[Token], start: int) -> tuple[ObjectRef, int]:
    if (
        len(tokens) < start + 3
        or not tokens[start].is_identifier
        or tokens[start + 1].text != "."
        or not tokens[start + 2].is_identifier
    ):
        raise ValidationError("Changes must qualify the target object with its schema.")
    return ObjectRef(tokens[start].name, tokens[start + 2].name), start + 3


def _references_clause(tokens: list[Token]) -> tuple[ObjectRef, ...]:
    found: list[ObjectRef] = []
    for index, token in enumerate(tokens):
        if token.kind is TokenKind.WORD and token.name == "REFERENCES":
            ref, _ = _qualified_target(tokens, index + 1)
            found.append(ref)
    return tuple(found)


def _previous_structural(tokens: list[Token], index: int) -> str | None:
    """Return the keyword before a possibly dotted identifier ending at ``index``."""
    cursor = index
    while cursor >= 2 and tokens[cursor - 1].text == "." and tokens[cursor - 2].is_identifier:
        cursor -= 2
    if cursor == 0 or tokens[cursor - 1].kind is not TokenKind.WORD:
        return None
    return tokens[cursor - 1].name


def _is_outer_join_marker(tokens: list[Token], index: int) -> bool:
    return [token.text for token in tokens[index : index + 3]] == ["(", "+", ")"]


def _is_interval_precision(tokens: list[Token], index: int) -> bool:
    return tokens[index].name in {"DAY", "SECOND", "YEAR"} and any(
        token.name == "INTERVAL" for token in tokens[max(0, index - 4) : index]
    )


def _inside_cast(tokens: list[Token], index: int) -> bool:
    return index >= 1 and tokens[index - 1].name == "AS"


def _is_cte_declaration(tokens: list[Token], index: int) -> bool:
    """Match ``WITH name (columns) AS (`` or ``, name (columns) AS (``."""
    if index == 0 or not (tokens[index - 1].name == "WITH" or tokens[index - 1].text == ","):
        return False
    if not any(token.kind is TokenKind.WORD and token.name == "WITH" for token in tokens[:index]):
        return False
    cursor = index + 2
    while cursor < len(tokens) and tokens[cursor].text != ")":
        if not (tokens[cursor].is_identifier or tokens[cursor].text == ","):
            return False
        cursor += 1
    return (
        cursor + 2 < len(tokens)
        and tokens[cursor + 1].kind is TokenKind.WORD
        and tokens[cursor + 1].name == "AS"
        and tokens[cursor + 2].text == "("
    )
