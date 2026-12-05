"""Evasion attempts against the read-only SQL policy and the change policy."""

import pytest

from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.sql import (
    ObjectRef,
    Operation,
    RiskLevel,
    SQLValidator,
    enforce_schema_policy,
)

VALIDATOR = SQLValidator(max_sql_bytes=10_000)


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "   -- only a comment",
        "SELECT 1 FROM dual;\nSELECT 2 FROM dual",
        "SELECT 1 FROM dual /* */ ; DROP TABLE t",
        "select * from t fOr/**/UpDaTe",
        "SELECT * FROM t FOR UPDATE SKIP LOCKED",
        "SELECT * FROM t@remote",
        'SELECT * FROM t@"remote"',
        "SELECT t.* FROM t, TABLE(pkg.rows()) x",
        "SELECT dbms_xslprocessor.read2clob('D','f') FROM dual",
        "SELECT UTL_INADDR.GET_HOST_ADDRESS('x') FROM dual",
        'SELECT "UTL_HTTP"."REQUEST"(\'http://x\') FROM dual',
        "SELECT sys.dbms_metadata.get_ddl('TABLE','T') FROM dual",
        "SELECT app.pkg.side_effect FROM dual",
        "SELECT app.seq.nextval FROM dual",
        'SELECT app.seq."NEXTVAL" FROM dual',
        "SELECT seq . currval FROM dual",
        "SELECT dbms_lock.sleep(10) FROM dual",
        "SELECT flatten(1) FROM dual",
        "SELECT my_function(id) FROM t",
        "WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END; SELECT f FROM dual",
        "SELECT httpuritype('http://x').getclob() FROM dual",
        "SELECT xmltype(bfilename('D','f'), 1) FROM dual",
        "SELECT extractvalue(xmltype('<!DOCTYPE a>'), '/a') FROM dual",
        "INSERT INTO t VALUES (1)",
        "MERGE INTO t USING u ON (t.id = u.id) WHEN MATCHED THEN UPDATE SET a = 1",
        "DECLARE x NUMBER; BEGIN NULL; END;",
        "EXPLAIN PLAN FOR SELECT 1 FROM dual",
        "LOCK TABLE t IN EXCLUSIVE MODE",
        "GRANT SELECT ON t TO u",
        "COMMIT",
        "SET ROLE dba",
        "EXEC proc",
        "TRUNCATE TABLE t",
        "SELECT q'[it's; DROP TABLE t]' FROM dual",
    ],
)
def test_read_policy_rejects(sql: str) -> None:
    with pytest.raises(OracleMCPError):
        VALIDATOR.analyze(sql, read_only=True)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 'a; DROP TABLE t' AS literal FROM dual",
        "SELECT 'FOR UPDATE' AS x FROM dual",
        "SELECT id FROM app.t UNION ALL SELECT id FROM app.u",
        "SELECT COUNT(*), MAX(created_at) FROM app.t GROUP BY status HAVING COUNT(*) > 1",
        "SELECT id, ROW_NUMBER() OVER (PARTITION BY status ORDER BY id) AS rn FROM app.t",
        "SELECT * FROM app.t ORDER BY id OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY",
        "WITH x AS (SELECT id FROM app.t) SELECT id FROM x WHERE id = :id",
        "SELECT NVL(a, 'x'), TO_CHAR(b, 'YYYY') FROM app.t /* comment */",
    ],
)
def test_read_policy_accepts_ordinary_queries(sql: str) -> None:
    assert VALIDATOR.analyze(sql, read_only=True).operation is Operation.SELECT


def test_oversized_statement_is_rejected() -> None:
    with pytest.raises(OracleMCPError):
        VALIDATOR.analyze("SELECT 1 FROM dual WHERE 1 = " + "1" * 11_000, read_only=True)


def test_subqueries_contribute_to_the_schema_policy() -> None:
    analysis = VALIDATOR.analyze(
        "SELECT id FROM app.t WHERE id IN (SELECT id FROM hidden.secrets)", read_only=True
    )
    with pytest.raises(OracleMCPError):
        enforce_schema_policy(analysis.references, ["APP"], [])


def test_cte_name_never_hides_a_real_object() -> None:
    analysis = VALIDATOR.analyze(
        "WITH secrets AS (SELECT id FROM hidden.secrets) SELECT id FROM secrets", read_only=True
    )
    assert ObjectRef("HIDDEN", "SECRETS") in analysis.references


@pytest.mark.parametrize("schema", ["SYS", "SYSTEM", "XDB", "AUDSYS"])
def test_oracle_maintained_schemas_are_closed_by_default(schema: str) -> None:
    with pytest.raises(OracleMCPError):
        enforce_schema_policy((ObjectRef(schema, "ANYTHING"),), [], [])


def test_dual_is_allowed_with_an_allowlist_and_restricted_objects_are_not() -> None:
    enforce_schema_policy((ObjectRef("SYS", "DUAL"),), ["APP"], [])
    with pytest.raises(OracleMCPError):
        enforce_schema_policy((ObjectRef("APP", "SALARIES"),), ["APP"], ["APP.SALARIES"])


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE people SET a = 1 WHERE id = 1",
        "UPDATE app.people SET a = 1",
        "DELETE FROM app.people",
        "DROP TABLE app.people",
        "TRUNCATE TABLE app.people",
        "GRANT DBA TO app",
        "CREATE USER x IDENTIFIED BY y",
        "ALTER USER app IDENTIFIED BY x",
        "CREATE DATABASE LINK l CONNECT TO a IDENTIFIED BY b USING 'c'",
        "CREATE OR REPLACE PROCEDURE app.p IS BEGIN NULL; END;",
        "BEGIN DELETE FROM app.people; END;",
        "ALTER SYSTEM SET processes = 1",
        "UPDATE sys.user$ SET password = 'x' WHERE name = 'SYS'",
        "UPDATE app.people SET a = 1 WHERE id = 1; COMMIT",
        "UPDATE app.people SET a = other.fn() WHERE id = 1",
        "INSERT INTO app.people@remote VALUES (1)",
    ],
)
def test_change_policy_rejects(sql: str) -> None:
    with pytest.raises(OracleMCPError):
        analysis = VALIDATOR.analyze_change(sql)
        enforce_schema_policy(analysis.references, ["APP"], [])


@pytest.mark.parametrize(
    ("sql", "operation"),
    [
        ("INSERT INTO app.people (id) VALUES (:id)", Operation.INSERT),
        ("UPDATE app.people SET a = :a WHERE id = :id", Operation.UPDATE),
        ("DELETE FROM app.people WHERE id = :id", Operation.DELETE),
        ("CREATE INDEX app.people_ix ON app.people (id)", Operation.CREATE),
    ],
)
def test_change_policy_accepts(sql: str, operation: Operation) -> None:
    analysis = VALIDATOR.analyze_change(sql)
    assert analysis.operation is operation
    assert analysis.target.schema == "APP"


def test_tautological_predicates_are_flagged() -> None:
    analysis = VALIDATOR.analyze_change("DELETE FROM app.people WHERE 1 = 1")
    assert analysis.risk is RiskLevel.HIGH
    assert analysis.warnings
