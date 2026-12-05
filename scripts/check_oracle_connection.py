#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import getpass
import socket
import time
from dataclasses import dataclass

from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config import Settings
from oracle_mcp.domain.connections import Environment
from oracle_mcp.infrastructure.oracle.diagnostic import safe_failure
from oracle_mcp.infrastructure.oracle.manager import initialize_driver, open_session


@dataclass(frozen=True, slots=True)
class DiagnosticResult:
    server_version: str
    elapsed_seconds: float


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Test a registered Oracle connection")
    result.add_argument("--connection", required=True)
    result.add_argument("--shared-readonly", action="store_true")
    return result


async def diagnose(connection_id: str, shared_readonly: bool) -> DiagnosticResult:
    settings = Settings()
    registry = ConnectionRegistry.from_yaml(settings.connections_config_path)
    connection = registry.get(connection_id)
    if connection.driver_mode.value != settings.oracle_driver_mode:
        raise RuntimeError("DRIVER_MODE_MISMATCH")
    initialize_driver(settings)
    if shared_readonly:
        if connection.environment is not Environment.PRODUCTION:
            raise RuntimeError("SHARED_MODE_REQUIRES_PRODUCTION")
        username = settings.resolve_secret("prod_shared_username")
        password = settings.resolve_secret("prod_shared_password")
        if not settings.prod_shared_enabled or not username or not password:
            raise RuntimeError("SHARED_CREDENTIAL_UNAVAILABLE")
    else:
        username = (await asyncio.to_thread(input, "Oracle username: ")).strip()
        password = await asyncio.to_thread(getpass.getpass, "Oracle password: ")
    if not username or not password:
        raise RuntimeError("CREDENTIAL_REQUIRED")

    await asyncio.to_thread(socket.getaddrinfo, connection.host, connection.port)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(connection.host, connection.port),
        timeout=connection.connection_timeout_seconds,
    )
    del reader
    writer.close()
    await writer.wait_closed()

    started = time.monotonic()
    oracle_connection = await open_session(connection, user=username, password=password)
    try:
        cursor = oracle_connection.cursor()
        await cursor.execute("SELECT 1 FROM DUAL")
        row = await cursor.fetchone()
        cursor.close()
        if row != (1,):
            raise RuntimeError("HEALTH_QUERY_FAILED")
        return DiagnosticResult(oracle_connection.version, time.monotonic() - started)
    finally:
        await oracle_connection.close()


def main() -> int:
    args = parser().parse_args()
    try:
        result = asyncio.run(diagnose(args.connection, args.shared_readonly))
    except BaseException as exc:
        print(f"Connection check failed: {safe_failure(exc)}")
        return 2
    print("DNS and TCP checks passed.")
    print("Authentication and SELECT 1 FROM DUAL succeeded")
    print(f"Oracle version: {result.server_version}")
    print(f"Tiempo: {result.elapsed_seconds:.3f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
