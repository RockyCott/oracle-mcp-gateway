from typing import Any

import oracledb
import pytest

from oracle_mcp.infrastructure.oracle.errors import is_connection_failure, translate


def failure(code: int = 0, full_code: str = "", dead: bool = False) -> oracledb.DatabaseError:
    class Detail:
        pass

    detail: Any = Detail()
    detail.code, detail.full_code, detail.is_session_dead = code, full_code, dead
    return oracledb.DatabaseError(detail)


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (failure(1017, "ORA-01017"), "ORACLE_CREDENTIAL_INVALID"),
        (failure(28000, "ORA-28000"), "ORACLE_CREDENTIAL_INVALID"),
        (failure(942, "ORA-00942"), "OBJECT_NOT_FOUND"),
        (failure(1031, "ORA-01031"), "ORACLE_PRIVILEGE_DENIED"),
        (failure(1456, "ORA-01456"), "OPERATION_FORBIDDEN"),
        (failure(0, "DPY-3015"), "ORACLE_DRIVER_UNSUPPORTED"),
        (failure(0, "DPY-4024"), "EXECUTION_TIMEOUT"),
        (failure(904, "ORA-00904"), "ORACLE_STATEMENT_ERROR"),
        (failure(12541, "ORA-12541"), "DATABASE_UNAVAILABLE"),
        (OSError("unreachable"), "DATABASE_UNAVAILABLE"),
    ],
)
def test_driver_errors_become_stable_codes(exc: Any, expected: str) -> None:
    assert translate(exc).code == expected


def test_only_lost_connections_make_an_outcome_unknown() -> None:
    assert is_connection_failure(failure(3113, "ORA-03113", dead=True))
    assert is_connection_failure(OSError())
    assert not is_connection_failure(failure(1, "ORA-00001"))
