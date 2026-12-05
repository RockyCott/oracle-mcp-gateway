from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from time import monotonic
from typing import Any

import oracledb
from pydantic import SecretStr

from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.connections import DatabaseConnection, DriverMode
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.oracle.errors import is_connection_failure, translate
from oracle_mcp.infrastructure.oracle.threaded import connect_threaded, create_threaded_pool


@dataclass(frozen=True, slots=True)
class OracleCredential:
    username: str
    password: SecretStr = field(repr=False)
    mode: CredentialMode
    binding_id: str | None
    version: int


@dataclass(frozen=True, slots=True)
class PoolKey:
    issuer: str | None
    subject: str | None
    connection_id: str
    oracle_username: str
    credential_mode: CredentialMode
    binding_id: str | None
    credential_version: int
    descriptor: str = ""

    @classmethod
    def for_operation(
        cls,
        identity: Principal,
        connection: DatabaseConnection,
        credential: OracleCredential,
    ) -> PoolKey:
        # Shared credentials may share a pool; personal credentials never do.
        personal = credential.mode is CredentialMode.PERSONAL
        return cls(
            issuer=identity.issuer if personal else None,
            subject=identity.subject if personal else None,
            connection_id=connection.id,
            oracle_username=credential.username.upper(),
            credential_mode=credential.mode,
            binding_id=credential.binding_id if personal else None,
            credential_version=credential.version,
            descriptor=connection.descriptor_fingerprint,
        )


@dataclass(slots=True)
class _PoolEntry:
    pool: Any
    last_used: float
    in_use: int = 0


def connect_arguments(connection: DatabaseConnection) -> dict[str, Any]:
    """Driver arguments for a registered target; never built from client input."""
    arguments: dict[str, Any] = {
        "host": connection.host,
        "port": connection.port,
        "service_name": connection.service_name,
        "sid": connection.sid,
        "protocol": "tcps" if connection.tls else "tcp",
        "tcp_connect_timeout": float(connection.connection_timeout_seconds),
        "retry_count": 0,
    }
    if connection.wallet_location:
        arguments["wallet_location"] = connection.wallet_location
    if connection.ssl_server_cert_dn:
        arguments["ssl_server_cert_dn"] = connection.ssl_server_cert_dn
    return arguments


async def _create_pool(mode: DriverMode, **arguments: Any) -> Any:
    if mode is DriverMode.THICK:
        return await create_threaded_pool(**arguments)
    return oracledb.create_pool_async(**arguments)


async def open_session(connection: DatabaseConnection, *, user: str, password: str) -> Any:
    """Open one standalone session outside every pool, for credential validation only."""
    arguments = {"user": user, "password": password, **connect_arguments(connection)}
    if connection.driver_mode is DriverMode.THICK:
        return await connect_threaded(**arguments)
    return await oracledb.connect_async(**arguments)


def initialize_driver(settings: Settings) -> None:
    if settings.oracle_driver_mode == DriverMode.THICK.value:
        oracledb.init_oracle_client(
            lib_dir=(
                str(settings.oracle_client_lib_dir) if settings.oracle_client_lib_dir else None
            ),
            driver_name="oracle-mcp:0.2.0",
        )
    else:
        oracledb.enable_thin_mode()  # type: ignore[no-untyped-call]


class OraclePoolManager:
    """Lazy, bounded pools isolated by identity, target, and credential version."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._pools: dict[PoolKey, _PoolEntry] = {}
        self._locks: dict[PoolKey, asyncio.Lock] = {}
        self._targets: dict[str, asyncio.Semaphore] = {}
        self._users: dict[tuple[str, str], int] = {}
        self._closed = False
        initialize_driver(settings)

    @property
    def utilization(self) -> dict[str, int]:
        return {
            "pools": len(self._pools),
            "busy": sum(entry.in_use for entry in self._pools.values()),
        }

    async def _entry(
        self,
        identity: Principal,
        connection: DatabaseConnection,
        credential: OracleCredential,
    ) -> _PoolEntry:
        if self._closed:
            raise OracleMCPError("DATABASE_UNAVAILABLE", "Oracle pool manager is closed.", 503)
        if connection.driver_mode.value != self._settings.oracle_driver_mode:
            raise OracleMCPError(
                "DATABASE_UNAVAILABLE",
                "The database requires a different process-wide Oracle driver mode.",
                503,
            )
        key = PoolKey.for_operation(identity, connection, credential)
        existing = self._pools.get(key)
        if existing is not None:
            return existing
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            existing = self._pools.get(key)
            if existing is not None:
                return existing
            await self._retire_superseded(key)
            await self.evict_idle()
            if len(self._pools) >= self._settings.max_oracle_pools:
                await self._evict_least_recently_used()
            try:
                pool = await _create_pool(
                    connection.driver_mode,
                    user=credential.username,
                    password=credential.password.get_secret_value(),
                    **connect_arguments(connection),
                    min=0,
                    max=connection.max_concurrency,
                    increment=1,
                    getmode=oracledb.POOL_GETMODE_TIMEDWAIT,
                    wait_timeout=connection.connection_timeout_seconds * 1000,
                    timeout=300,
                    max_lifetime_session=3600,
                    ping_interval=60,
                    stmtcachesize=20,
                    connection_id_prefix="oracle-mcp-",
                    program="oracle-mcp",
                    driver_name="oracle-mcp:0.2.0",
                )
            except (oracledb.Error, OSError) as exc:
                raise OracleMCPError(
                    "DATABASE_UNAVAILABLE",
                    "Oracle connection pool could not be created.",
                    503,
                    True,
                ) from exc
            entry = _PoolEntry(pool, monotonic())
            self._pools[key] = entry
            return entry

    @asynccontextmanager
    async def slot(
        self, identity: Principal, connection: DatabaseConnection
    ) -> AsyncIterator[None]:
        """Apply per-user and per-target limits before touching a pool."""
        user = identity.stable_key
        if self._users.get(user, 0) >= self._settings.max_concurrent_per_user:
            raise OracleMCPError(
                "CONCURRENCY_LIMIT_EXCEEDED",
                "Too many concurrent operations for this user.",
                429,
                True,
            )
        semaphore = self._targets.setdefault(
            connection.id, asyncio.Semaphore(connection.max_concurrency)
        )
        self._users[user] = self._users.get(user, 0) + 1
        try:
            try:
                async with asyncio.timeout(connection.connection_timeout_seconds):
                    await semaphore.acquire()
            except TimeoutError as exc:
                raise OracleMCPError(
                    "CONCURRENCY_LIMIT_EXCEEDED", "The database target is busy.", 429, True
                ) from exc
            try:
                yield
            finally:
                semaphore.release()
        finally:
            remaining = self._users[user] - 1
            if remaining:
                self._users[user] = remaining
            else:
                del self._users[user]

    @asynccontextmanager
    async def acquire(
        self,
        identity: Principal,
        connection: DatabaseConnection,
        credential: OracleCredential,
        correlation_id: str,
        action: str,
        *,
        call_timeout_seconds: int | None = None,
    ) -> AsyncIterator[oracledb.AsyncConnection]:
        entry = await self._entry(identity, connection, credential)
        entry.in_use += 1
        entry.last_used = monotonic()
        try:
            try:
                oracle_connection = await entry.pool.acquire()
            except (oracledb.Error, OSError) as exc:
                raise translate(exc) from exc
            reusable = False
            try:
                oracle_connection.call_timeout = (call_timeout_seconds or 0) * 1000
                oracle_connection.client_identifier = identity.subject[:64]
                oracle_connection.module = "oracle-mcp"
                oracle_connection.action = f"{action}:{correlation_id}"[:64]
                yield oracle_connection
                reusable = True
            except OracleMCPError:
                reusable = True
                raise
            except (oracledb.Error, OSError) as exc:
                # A rejected statement leaves a healthy session; a dead socket does not.
                reusable = not is_connection_failure(exc)
                raise
            finally:
                await self._release(entry.pool, oracle_connection, reusable=reusable)
        finally:
            entry.in_use -= 1
            entry.last_used = monotonic()

    @staticmethod
    async def _release(
        pool: Any,
        oracle_connection: oracledb.AsyncConnection,
        *,
        reusable: bool,
    ) -> None:
        """Never return a connection with unresolved state to the pool."""
        if reusable:
            try:
                await oracle_connection.rollback()
                oracle_connection.action = ""
                oracle_connection.module = ""
                oracle_connection.client_identifier = ""
            except (oracledb.Error, OSError):
                reusable = False
        try:
            if reusable:
                await pool.release(oracle_connection)
            else:
                await pool.drop(oracle_connection)
        except (oracledb.Error, OSError):
            return

    async def _retire_superseded(self, key: PoolKey) -> None:
        if key.binding_id is None:
            return
        for other in list(self._pools):
            if other.binding_id == key.binding_id and other != key:
                await self._close_key(other)

    async def evict_idle(self) -> None:
        threshold = monotonic() - self._settings.pool_idle_seconds
        for key, entry in list(self._pools.items()):
            if entry.in_use == 0 and entry.last_used < threshold:
                await self._close_key(key)

    async def _evict_least_recently_used(self) -> None:
        idle = [(entry.last_used, key) for key, entry in self._pools.items() if not entry.in_use]
        if not idle:
            raise OracleMCPError(
                "CONCURRENCY_LIMIT_EXCEEDED", "All Oracle pools are in use.", 429, True
            )
        await self._close_key(min(idle, key=lambda item: item[0])[1])

    async def _close_key(self, key: PoolKey) -> None:
        entry = self._pools.pop(key, None)
        self._locks.pop(key, None)
        if entry is None:
            return
        try:
            await entry.pool.close(force=True)
        except (oracledb.Error, OSError):
            return

    async def invalidate_binding(self, binding_id: str) -> None:
        for key in [
            key
            for key in self._pools
            if key.credential_mode is CredentialMode.PERSONAL and key.binding_id == binding_id
        ]:
            await self._close_key(key)

    async def invalidate_identity(self, issuer: str, subject: str, connection_id: str) -> None:
        for key in [
            key
            for key in self._pools
            if key.issuer == issuer
            and key.subject == subject
            and key.connection_id == connection_id
        ]:
            await self._close_key(key)

    async def invalidate_shared(self, connection_id: str) -> None:
        for key in [
            key
            for key in self._pools
            if key.credential_mode is CredentialMode.SHARED_READONLY
            and key.connection_id == connection_id
        ]:
            await self._close_key(key)

    async def close(self) -> None:
        self._closed = True
        for key in list(self._pools):
            await self._close_key(key)


async def validate_login(
    settings: Settings, connection: DatabaseConnection, username: str, password: str
) -> bool:
    """Verify credentials once against a registered target.

    Returns ``False`` only for an authentication rejection; an unreachable target
    raises so that users are not told their password is wrong during an outage.
    """
    if connection.driver_mode.value != settings.oracle_driver_mode:
        raise OracleMCPError(
            "DATABASE_UNAVAILABLE", "The database requires a different driver mode.", 503
        )
    oracle_connection = None
    try:
        async with asyncio.timeout(connection.connection_timeout_seconds + 2):
            oracle_connection = await open_session(connection, user=username, password=password)
        return True
    except TimeoutError as exc:
        raise OracleMCPError(
            "DATABASE_UNAVAILABLE", "The Oracle database is unavailable.", 503, True
        ) from exc
    except (oracledb.Error, OSError) as exc:
        failure = translate(exc)
        if failure.code == "ORACLE_CREDENTIAL_INVALID":
            return False
        raise failure from exc
    finally:
        if oracle_connection is not None:
            await oracle_connection.close()
