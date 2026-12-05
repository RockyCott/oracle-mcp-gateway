import socket

import oracledb

from oracle_mcp.infrastructure.oracle.diagnostic import safe_failure


def test_diagnostic_sanitizes_network_failure() -> None:
    assert safe_failure(socket.gaierror("private hostname")) == "NETWORK_OR_LISTENER_ERROR"


def test_diagnostic_does_not_return_unknown_exception_details() -> None:
    assert safe_failure(ValueError("password was invalid")) == "DIAGNOSTIC_ERROR"


def test_diagnostic_classifies_oracle_error_without_message() -> None:
    assert safe_failure(oracledb.DatabaseError("sensitive driver details")) == (
        "ORACLE_CONNECTION_ERROR"
    )
