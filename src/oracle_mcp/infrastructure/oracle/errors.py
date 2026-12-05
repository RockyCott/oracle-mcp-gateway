"""Translate driver failures into stable, non-sensitive application errors."""

from __future__ import annotations

import oracledb

from oracle_mcp.domain.errors import OracleMCPError

AUTHENTICATION_CODES = frozenset({1005, 1017, 28000, 28001, 28003, 1045})
_PRIVILEGE_CODES = frozenset({1031, 1720, 41900})
_TIMEOUT_CODES = frozenset({1013, 3136, 3156})
_READ_ONLY_CODES = frozenset({1456, 14551, 16000})
_UNAVAILABLE_CODES = frozenset({1033, 1034, 1089, 1090, 3113, 3114, 3135, 12514, 12541, 12170})


# Name resolution and socket setup surface as plain OSError from the thin driver.
type OracleFailure = oracledb.Error | OSError


def oracle_code(exc: OracleFailure) -> int:
    error = exc.args[0] if exc.args else None
    return int(getattr(error, "code", 0) or 0)


def driver_code(exc: OracleFailure) -> str:
    error = exc.args[0] if exc.args else None
    return str(getattr(error, "full_code", "") or "")


def is_connection_failure(exc: OracleFailure) -> bool:
    """True when the outcome of an in-flight statement cannot be known."""
    if isinstance(exc, OSError):
        return True
    error = exc.args[0] if exc.args else None
    if bool(getattr(error, "is_session_dead", False)):
        return True
    return oracle_code(exc) in _UNAVAILABLE_CODES or driver_code(exc).startswith(("DPY-", "DPI-"))


def translate(exc: OracleFailure) -> OracleMCPError:
    if isinstance(exc, OSError):
        return OracleMCPError(
            "DATABASE_UNAVAILABLE", "The Oracle database is unavailable.", 503, True
        )
    code = oracle_code(exc)
    details = {"oracle_code": f"ORA-{code:05d}"} if code else {}
    if code in AUTHENTICATION_CODES:
        return OracleMCPError(
            "ORACLE_CREDENTIAL_INVALID",
            "Oracle rejected the stored credential; reauthenticate the account.",
            403,
            details=details,
        )
    if driver_code(exc) in {"DPY-3001", "DPY-3010", "DPY-3015"}:
        return OracleMCPError(
            "ORACLE_DRIVER_UNSUPPORTED",
            "The account or database requires the Thick driver mode.",
            422,
            details={"oracle_code": driver_code(exc)},
        )
    if code in _TIMEOUT_CODES or driver_code(exc) in {"DPY-4024"}:
        return OracleMCPError(
            "EXECUTION_TIMEOUT", "Oracle query exceeded the configured timeout.", 504, True
        )
    if code == 942:
        return OracleMCPError(
            "OBJECT_NOT_FOUND",
            "The object does not exist or the Oracle account cannot see it.",
            404,
            details=details,
        )
    if code in _PRIVILEGE_CODES:
        return OracleMCPError(
            "ORACLE_PRIVILEGE_DENIED",
            "The Oracle account lacks a required database privilege.",
            403,
            details=details,
        )
    if code in _READ_ONLY_CODES:
        return OracleMCPError(
            "OPERATION_FORBIDDEN",
            "Oracle rejected a write attempted inside a read-only operation.",
            403,
            details=details,
        )
    if driver_code(exc) in {"DPY-4008", "DPY-4009", "DPY-4010"} or code in {1008, 1036, 1745}:
        return OracleMCPError(
            "INVALID_BINDS",
            "Bind parameters do not match the placeholders in the statement.",
            422,
            details=details,
        )
    if code and not is_connection_failure(exc):
        return OracleMCPError(
            "ORACLE_STATEMENT_ERROR", "Oracle rejected the statement.", 422, details=details
        )
    return OracleMCPError(
        "DATABASE_UNAVAILABLE", "The Oracle database is unavailable.", 503, True, details
    )
