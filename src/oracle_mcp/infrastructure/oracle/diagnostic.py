from __future__ import annotations

import socket

import oracledb


def safe_failure(exc: BaseException) -> str:
    """Classify connectivity failures without returning driver or target details."""
    if isinstance(exc, (TimeoutError, socket.gaierror, ConnectionError, OSError)):
        return "NETWORK_OR_LISTENER_ERROR"
    if isinstance(exc, oracledb.Error):
        error = exc.args[0] if exc.args else None
        code = getattr(error, "code", 0)
        if code in {1017, 28000, 28001, 28002}:
            return "ORACLE_AUTHENTICATION_ERROR"
        return "ORACLE_CONNECTION_ERROR"
    return str(exc) if isinstance(exc, RuntimeError) else "DIAGNOSTIC_ERROR"
