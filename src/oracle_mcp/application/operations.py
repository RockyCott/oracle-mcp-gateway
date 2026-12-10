from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from time import monotonic
from typing import Any

import oracledb
import structlog

from oracle_mcp.application.authorization import AuthorizationService, Capability
from oracle_mcp.application.credential_service import CredentialService
from oracle_mcp.application.query_service import QueryService
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.infrastructure.observability import METRICS
from oracle_mcp.infrastructure.oracle.errors import translate
from oracle_mcp.infrastructure.oracle.manager import OracleCredential, OraclePoolManager
from oracle_mcp.infrastructure.postgres.repositories import AuditRecord, AuditRepository

logger = structlog.get_logger(__name__)


@dataclass(slots=True)
class OperationContext:
    """Everything one bounded Oracle read may use; never shared between calls."""

    principal: Principal
    connection: DatabaseConnection
    credential: OracleCredential
    oracle: oracledb.AsyncConnection
    correlation_id: uuid.UUID
    row_count: int | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class OperationOutcome[T]:
    value: T
    connection: DatabaseConnection
    credential_mode: CredentialMode
    correlation_id: uuid.UUID
    duration_ms: int

    def envelope(self) -> dict[str, Any]:
        return {
            "status": "success",
            "connection_id": self.connection.id,
            "environment": self.connection.environment.value,
            "credential_mode": self.credential_mode.value,
            "correlation_id": str(self.correlation_id),
            "execution_time_ms": self.duration_ms,
        }


class OracleOperations:
    """Authorize, audit, and run every read-only Oracle operation.

    Both MCP tools and portal pages use this path, so no caller can reach Oracle
    without authorization, an audit record, concurrency limits, and a read-only
    transaction.
    """

    def __init__(
        self,
        registry: ConnectionRegistry,
        authorization: AuthorizationService,
        credentials: CredentialService,
        pools: OraclePoolManager,
        queries: QueryService,
        audit: AuditRepository,
    ) -> None:
        self._registry = registry
        self._authorization = authorization
        self._credentials = credentials
        self._pools = pools
        self._queries = queries
        self._audit = audit

    async def run[T](
        self,
        principal: Principal,
        connection_id: str,
        mode: CredentialMode,
        capability: Capability,
        event: str,
        work: Callable[[OperationContext], Awaitable[T]],
        *,
        operation: str = "SELECT",
        fingerprint: str | None = None,
        details: dict[str, Any] | None = None,
        read_only: bool = True,
    ) -> OperationOutcome[T]:
        correlation_id = uuid.uuid4()
        started = monotonic()
        connection: DatabaseConnection | None = None
        credential: OracleCredential | None = None

        def record(
            outcome: str,
            *,
            row_count: int | None = None,
            extra: dict[str, Any] | None = None,
        ) -> AuditRecord:
            return AuditRecord(
                event_type=event,
                outcome=outcome,
                correlation_id=correlation_id,
                principal=principal,
                connection_id=connection.id if connection else connection_id[:63],
                environment=connection.environment.value if connection else None,
                credential_mode=credential.mode.value if credential else mode.value,
                operation=operation,
                fingerprint=fingerprint,
                duration_ms=round((monotonic() - started) * 1000),
                row_count=row_count,
                details={**(details or {}), **(extra or {})},
            )

        try:
            connection = self._registry.get(connection_id)
            self._authorization.require(principal, connection, capability)
            credential = await self._credentials.resolve(principal, connection, mode)
        except OracleMCPError as exc:
            exc.details.setdefault("correlation_id", str(correlation_id))
            exc.details.setdefault("connection_id", connection_id)
            await self._append(record("denied", extra={"error_code": exc.code}))
            METRICS.count("oracle_operations_total", event=event, outcome="denied")
            raise

        await self._append(record("started"))
        context: OperationContext | None = None
        try:
            async with self._pools.slot(principal, connection):
                limits = self._queries.limits(connection)
                # The driver timeout is primary; this backstop covers a wedged socket.
                async with asyncio.timeout(
                    limits.timeout_seconds + connection.connection_timeout_seconds + 5
                ):
                    async with self._pools.acquire(
                        principal,
                        connection,
                        credential,
                        str(correlation_id),
                        operation,
                        call_timeout_seconds=limits.timeout_seconds,
                    ) as oracle:
                        context = OperationContext(
                            principal, connection, credential, oracle, correlation_id
                        )
                        if read_only:
                            cursor = oracle.cursor()
                            try:
                                await cursor.execute("SET TRANSACTION READ ONLY")
                            finally:
                                cursor.close()
                        value = await work(context)
        except (OracleMCPError, oracledb.Error, OSError) as raw:
            error = _normalize(raw)
            error.details.setdefault("correlation_id", str(correlation_id))
            error.details.setdefault("connection_id", connection.id)
            if (
                error.code == "ORACLE_CREDENTIAL_INVALID"
                and principal.provider is AuthenticationProvider.LOCAL
                and credential.binding_id is None
            ):
                self._credentials.reject_local_credential()
                await self._pools.invalidate_identity(
                    principal.issuer, principal.subject, connection.id
                )
                error = OracleMCPError(
                    "ORACLE_LOCAL_CREDENTIAL_INVALID",
                    "Update the rejected local Oracle credential and restart the MCP.",
                    403,
                    details={"correlation_id": str(correlation_id), "connection_id": connection.id},
                )
            elif error.code == "ORACLE_CREDENTIAL_INVALID" and credential.binding_id:
                if await self._credentials.mark_invalid(credential.binding_id, credential.version):
                    await self._pools.invalidate_binding(credential.binding_id)
            elif error.code == "ORACLE_CREDENTIAL_INVALID":
                await self._pools.invalidate_shared(connection.id)
            await self._append(record("failed", extra={"error_code": error.code}))
            METRICS.count("oracle_operations_total", event=event, outcome="failed")
            if error is raw:
                raise
            raise error from raw

        duration = round((monotonic() - started) * 1000)
        try:
            await self._append(
                record("succeeded", row_count=context.row_count, extra=context.details)
            )
        except OracleMCPError as exc:
            # The read happened but its outcome could not be audited: withhold the
            # result and leave the "started" record for reconciliation.
            logger.error("audit_outcome_lost", correlation_id=str(correlation_id), event_type=event)
            exc.details["correlation_id"] = str(correlation_id)
            raise
        if credential.binding_id:
            await self._credentials.mark_used(credential.binding_id)
        METRICS.count("oracle_operations_total", event=event, outcome="succeeded")
        METRICS.observe("oracle_operation_duration_ms", duration, event=event)
        return OperationOutcome(value, connection, credential.mode, correlation_id, duration)

    async def _append(self, record: AuditRecord) -> None:
        await append_required(self._audit, record)


async def append_required(audit: AuditRepository, record: AuditRecord) -> None:
    """Mandatory audit write: failing to persist must deny the operation."""
    try:
        await audit.append(record)
    except Exception as exc:
        METRICS.count("audit_failures_total")
        logger.error("audit_persistence_failed", event_type=record.event_type)
        raise OracleMCPError(
            "AUDIT_PERSISTENCE_FAILED",
            "Mandatory audit persistence is unavailable.",
            503,
            True,
        ) from exc


def _normalize(exc: Exception) -> OracleMCPError:
    if isinstance(exc, OracleMCPError):
        return exc
    if not isinstance(exc, TimeoutError) and isinstance(exc, (oracledb.Error, OSError)):
        return translate(exc)
    return OracleMCPError(
        "EXECUTION_TIMEOUT", "Oracle query exceeded the configured timeout.", 504, True
    )
