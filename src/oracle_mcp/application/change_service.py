from __future__ import annotations

import asyncio
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import Any

import oracledb
import structlog
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from oracle_mcp.application.authorization import AuthorizationService, Capability
from oracle_mcp.application.credential_service import CredentialService
from oracle_mcp.application.operations import OperationContext, OracleOperations, append_required
from oracle_mcp.application.query_service import QueryService, validate_binds
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.approvals import Approval, ApprovalState
from oracle_mcp.domain.connections import DatabaseConnection, Environment
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.errors import AuthorizationError, OracleMCPError, ValidationError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.domain.sql import (
    POLICY_VERSION,
    ChangeAnalysis,
    Operation,
    enforce_schema_policy,
    operation_fingerprint,
)
from oracle_mcp.infrastructure.observability import METRICS
from oracle_mcp.infrastructure.oracle.errors import is_connection_failure, translate
from oracle_mcp.infrastructure.oracle.manager import OracleCredential, OraclePoolManager
from oracle_mcp.infrastructure.postgres.models import (
    ApprovalDecision,
    ApprovalRequest,
    ChangePlan,
    DatabaseConnectionRecord,
    ExecutionAttempt,
    User,
)
from oracle_mcp.infrastructure.postgres.repositories import AuditRecord, AuditRepository

logger = structlog.get_logger(__name__)

_OPEN_STATES = (
    ApprovalState.DRAFT.value,
    ApprovalState.PENDING_APPROVAL.value,
    ApprovalState.APPROVED.value,
)


@dataclass(frozen=True, slots=True)
class ChangeView:
    """Full protected view of a request, for its owner and authorized approvers."""

    request: ApprovalRequest
    plan: ChangePlan
    requester: User
    connection_id: str
    environment: str
    decisions: list[tuple[ApprovalDecision, User]]
    attempts: list[ExecutionAttempt]

    @property
    def state(self) -> ApprovalState:
        if self.request.state in _OPEN_STATES and self.request.expires_at <= datetime.now(UTC):
            return ApprovalState.EXPIRED
        return ApprovalState(self.request.state)

    def summary(self, base_url: str) -> dict[str, Any]:
        last = self.attempts[-1] if self.attempts else None
        return {
            "request_id": str(self.request.id),
            "state": self.state.value,
            "connection_id": self.connection_id,
            "environment": self.environment,
            "operation": self.plan.operation,
            "target_objects": self.plan.target_objects,
            "risk_level": self.plan.risk_level,
            "justification": self.plan.justification,
            "sql": self.plan.sql_text,
            "bind_names": sorted(self.plan.bind_parameters),
            "impact": self.plan.impact_analysis,
            "max_affected_rows": self.plan.max_affected_rows,
            "independent_approval_required": self.request.independent_required,
            "fingerprint": self.request.fingerprint,
            "created_at": self.request.created_at.isoformat(),
            "expires_at": self.request.expires_at.isoformat(),
            "executed": self.request.state == ApprovalState.EXECUTED.value,
            "approval_url": f"{base_url}/portal/requests/{self.request.id}",
            "decisions": [
                {
                    "decision": decision.decision,
                    "reason": decision.reason,
                    "decided_by": user.display_name,
                    "decided_at": decision.decided_at.isoformat(),
                }
                for decision, user in self.decisions
            ],
            "execution": (
                {
                    "status": last.status,
                    "affected_rows": last.affected_rows,
                    "error": last.sanitized_error,
                    "correlation_id": str(last.correlation_id),
                    "started_at": last.started_at.isoformat(),
                    "completed_at": last.completed_at.isoformat() if last.completed_at else None,
                }
                if last
                else None
            ),
        }


class ChangeService:
    """Prepare -> request -> independent decision -> single controlled execution."""

    def __init__(
        self,
        settings: Settings,
        sessions: async_sessionmaker[AsyncSession],
        registry: ConnectionRegistry,
        authorization: AuthorizationService,
        credentials: CredentialService,
        pools: OraclePoolManager,
        queries: QueryService,
        operations: OracleOperations,
        audit: AuditRepository,
    ) -> None:
        self._settings = settings
        self._sessions = sessions
        self._registry = registry
        self._authorization = authorization
        self._credentials = credentials
        self._pools = pools
        self._queries = queries
        self._operations = operations
        self._audit = audit

    def analyze(self, connection: DatabaseConnection, sql: str) -> ChangeAnalysis:
        analysis = self._queries.validator.analyze_change(sql)
        enforce_schema_policy(
            (analysis.target, *analysis.references),
            connection.allowed_schemas,
            connection.restricted_objects,
        )
        return analysis

    async def validate(self, principal: Principal, connection_id: str, sql: str) -> dict[str, Any]:
        connection = self._registry.get(connection_id)
        self._authorization.require(principal, connection, Capability.CHANGE_REQUEST)
        analysis = self.analyze(connection, sql)
        return {
            "status": "success",
            "connection_id": connection.id,
            "environment": connection.environment.value,
            "operation": analysis.operation.value,
            "target": str(analysis.target),
            "risk_level": analysis.risk.value,
            "is_ddl": analysis.is_ddl,
            "warnings": list(analysis.warnings),
            "independent_approval_required": connection.approval_required,
            "executed": False,
        }

    async def prepare(
        self,
        principal: Principal,
        user_id: uuid.UUID,
        connection_id: str,
        sql: str,
        binds: dict[str, Any],
        justification: str,
        max_affected_rows: int | None,
    ) -> ChangeView:
        connection = self._registry.get(connection_id)
        self._authorization.require(principal, connection, Capability.CHANGE_REQUEST)
        justification = justification.strip()
        if not 10 <= len(justification) <= 2000:
            raise ValidationError("A justification between 10 and 2000 characters is required.")
        validate_binds(binds)
        analysis = self.analyze(connection, sql)
        if analysis.is_ddl and binds:
            raise ValidationError("Oracle DDL does not accept bind parameters.")
        # Changes always run as the requester: the shared account can never write.
        credential = await self._credentials.resolve(principal, connection, CredentialMode.PERSONAL)
        assert credential.binding_id is not None
        limit = min(
            max_affected_rows or self._settings.change_max_affected_rows,
            self._settings.change_max_affected_rows,
        )
        impact = await self._preview(principal, connection, analysis, binds)
        fingerprint = self._fingerprint(
            principal.stable_key, connection, credential, analysis.executable_sql, binds, limit
        )
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            record = (
                await session.execute(
                    select(DatabaseConnectionRecord).where(
                        DatabaseConnectionRecord.connection_id == connection.id
                    )
                )
            ).scalar_one()
            plan = ChangePlan(
                id=uuid.uuid4(),
                requester_id=user_id,
                connection_id=record.id,
                credential_binding_id=uuid.UUID(credential.binding_id),
                credential_version=credential.version,
                sql_text=analysis.executable_sql,
                bind_parameters=binds,
                operation=analysis.operation.value,
                target_objects=[str(analysis.target)],
                justification=justification,
                impact_analysis=impact,
                risk_level=analysis.risk.value,
                policy_version=POLICY_VERSION,
                fingerprint=fingerprint,
                connection_version=connection.configuration_fingerprint,
                max_affected_rows=limit,
                session_id=principal.session_id,
            )
            request = ApprovalRequest(
                id=uuid.uuid4(),
                change_plan_id=plan.id,
                requester_id=user_id,
                state=ApprovalState.DRAFT.value,
                fingerprint=fingerprint,
                expires_at=now + timedelta(seconds=self._settings.approval_ttl),
                independent_required=connection.approval_required,
            )
            session.add(plan)
            await session.flush()
            session.add(request)
        await self._record(principal, "change.prepared", "succeeded", connection, request, plan)
        return await self.get(principal, request.id)

    async def submit(self, principal: Principal, request_id: uuid.UUID) -> ChangeView:
        await self._transition(
            principal, request_id, ApprovalState.PENDING_APPROVAL, "change.submitted"
        )
        return await self.get(principal, request_id)

    async def cancel(self, principal: Principal, request_id: uuid.UUID) -> ChangeView:
        await self._transition(principal, request_id, ApprovalState.CANCELLED, "change.cancelled")
        return await self.get(principal, request_id)

    async def decide(
        self,
        principal: Principal,
        user_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        approve: bool,
        reason: str,
    ) -> ChangeView:
        """Record one human decision. Only the authenticated portal calls this."""
        if principal.scope_limited:
            raise AuthorizationError(
                "OPERATION_FORBIDDEN", "Decisions require an authenticated browser session."
            )
        reason = reason.strip()
        if not approve and len(reason) < 5:
            raise ValidationError("A rejection requires a reason.")
        view = await self.get(principal, request_id, for_decision=True)
        own = (view.requester.issuer, view.requester.subject) == principal.stable_key
        connection = self._registry.get(view.connection_id)
        if view.request.independent_required or connection.approval_required or not own:
            self._authorization.require(principal, connection, Capability.CHANGE_APPROVE)
        else:
            self._authorization.require(principal, connection, Capability.CHANGE_REQUEST)
        if approve and connection.configuration_fingerprint != view.plan.connection_version:
            raise OracleMCPError(
                "EXECUTION_CONFLICT", "The connection policy changed after preparation.", 409
            )
        target = ApprovalState.APPROVED if approve else ApprovalState.REJECTED

        def add_decision(session: AsyncSession, request: ApprovalRequest) -> None:
            session.add(
                ApprovalDecision(
                    approval_request_id=request.id,
                    approver_id=user_id,
                    decision=target.value,
                    reason=reason[:2000] or None,
                )
            )

        await self._transition(
            principal,
            request_id,
            target,
            f"approval.{target.value}",
            side_effect=add_decision,
        )
        return await self.get(principal, request_id, for_decision=True)

    async def execute(self, principal: Principal, request_id: uuid.UUID) -> ChangeView:
        """Execute exactly the approved statement, at most once."""
        view = await self.get(principal, request_id)
        connection = self._registry.get(view.connection_id)
        self._authorization.require(principal, connection, Capability.CHANGE_EXECUTE)
        if (
            connection.environment is Environment.PRODUCTION
            and not self._settings.enable_production_execution
        ):
            raise OracleMCPError(
                "PRODUCTION_EXECUTION_DISABLED",
                "Production execution is disabled in this deployment.",
                403,
            )
        plan = view.plan
        analysis = self.analyze(connection, plan.sql_text)
        credential = await self._credentials.resolve_exact(
            principal, connection, plan.credential_binding_id, plan.credential_version
        )
        current = self._fingerprint(
            principal.stable_key,
            connection,
            credential,
            analysis.executable_sql,
            plan.bind_parameters,
            plan.max_affected_rows,
        )
        correlation_id = uuid.uuid4()

        def reserve(session: AsyncSession, request: ApprovalRequest) -> None:
            request.reserved_at = datetime.now(UTC)
            session.add(
                ExecutionAttempt(
                    approval_request_id=request.id,
                    status=ApprovalState.EXECUTING.value,
                    correlation_id=correlation_id,
                )
            )

        await self._transition(
            principal,
            request_id,
            ApprovalState.EXECUTING,
            "change.execution_reserved",
            fingerprint=current,
            side_effect=reserve,
            correlation_id=correlation_id,
        )
        started = monotonic()
        state, rows, error = await self._run(
            principal, connection, credential, analysis, plan, correlation_id
        )
        await self._complete(request_id, correlation_id, state, rows, error)
        METRICS.count("change_executions_total", outcome=state.value)
        await self._record(
            principal,
            "change.executed",
            state.value,
            connection,
            view.request,
            plan,
            correlation_id=correlation_id,
            duration_ms=round((monotonic() - started) * 1000),
            row_count=rows,
            details={"error_code": error} if error else None,
        )
        return await self.get(principal, request_id)

    async def reconcile(
        self,
        principal: Principal,
        user_id: uuid.UUID,
        request_id: uuid.UUID,
        *,
        executed: bool,
        reason: str,
    ) -> ChangeView:
        """Administrative resolution of an unknown outcome after human verification."""
        self._authorization.require_global(principal, Capability.CONNECTION_MANAGE)
        reason = reason.strip()
        if len(reason) < 10:
            raise ValidationError("Reconciliation requires a documented verification.")
        target = ApprovalState.EXECUTED if executed else ApprovalState.FAILED

        def note(session: AsyncSession, request: ApprovalRequest) -> None:
            request.completed_at = datetime.now(UTC)
            session.add(
                ApprovalDecision(
                    approval_request_id=request.id,
                    approver_id=user_id,
                    decision=f"rec_{target.value}"[:16],
                    reason=reason[:2000],
                )
            )

        await self._transition(
            principal,
            request_id,
            target,
            "change.reconciled",
            required_state=ApprovalState.EXECUTION_UNKNOWN,
            side_effect=note,
        )
        return await self.get(principal, request_id, for_decision=True)

    async def get(
        self, principal: Principal, request_id: uuid.UUID, *, for_decision: bool = False
    ) -> ChangeView:
        async with self._sessions() as session:
            view = await self._load(session, request_id)
        if view is None:
            raise _not_found()
        own = (view.requester.issuer, view.requester.subject) == principal.stable_key
        if not own:
            permitted = for_decision and (
                self._authorization.allows(principal, Capability.CHANGE_APPROVE)
                or self._authorization.allows(principal, Capability.CONNECTION_MANAGE)
            )
            if not permitted:
                raise _not_found()
        return view

    async def list_mine(self, user_id: uuid.UUID, *, limit: int = 50) -> list[ChangeView]:
        return await self._list(ApprovalRequest.requester_id == user_id, limit)

    async def list_for_approval(
        self, principal: Principal, *, pending_only: bool, limit: int = 50
    ) -> list[ChangeView]:
        self._authorization.require_global(principal, Capability.CHANGE_APPROVE)
        condition = (
            (ApprovalRequest.state == ApprovalState.PENDING_APPROVAL.value)
            & (ApprovalRequest.expires_at > datetime.now(UTC))
            if pending_only
            else ApprovalRequest.state != ApprovalState.DRAFT.value
        )
        return await self._list(condition, limit)

    async def list_unknown(self, principal: Principal) -> list[ChangeView]:
        self._authorization.require_global(principal, Capability.CONNECTION_MANAGE)
        return await self._list(ApprovalRequest.state == ApprovalState.EXECUTION_UNKNOWN.value, 50)

    async def expire_stale(self) -> tuple[int, int]:
        """Expire open requests; a reservation orphaned by a crash becomes unknown."""
        now = datetime.now(UTC)
        async with self._sessions.begin() as session:
            stale = list(
                (
                    await session.execute(
                        select(ApprovalRequest)
                        .where(
                            or_(
                                ApprovalRequest.state.in_(_OPEN_STATES)
                                & (ApprovalRequest.expires_at <= now),
                                (ApprovalRequest.state == ApprovalState.EXECUTING.value)
                                & (ApprovalRequest.reserved_at <= now - timedelta(minutes=15)),
                            )
                        )
                        .with_for_update(skip_locked=True)
                    )
                ).scalars()
            )
            expired = unknown = 0
            for request in stale:
                if request.state == ApprovalState.EXECUTING.value:
                    request.state = ApprovalState.EXECUTION_UNKNOWN.value
                    attempts = (
                        await session.execute(
                            select(ExecutionAttempt).where(
                                ExecutionAttempt.approval_request_id == request.id
                            )
                        )
                    ).scalars()
                    for attempt in attempts:
                        attempt.status = ApprovalState.EXECUTION_UNKNOWN.value
                        attempt.sanitized_error = "PROCESS_INTERRUPTED"
                    unknown += 1
                else:
                    request.state = ApprovalState.EXPIRED.value
                    expired += 1
        return expired, unknown

    async def _preview(
        self,
        principal: Principal,
        connection: DatabaseConnection,
        analysis: ChangeAnalysis,
        binds: dict[str, Any],
    ) -> dict[str, Any]:
        impact: dict[str, Any] = {
            "warnings": list(analysis.warnings),
            "transactional": not analysis.is_ddl,
            "estimated_rows": None,
        }
        if analysis.estimate_sql is None or "read" not in connection.allowed_operations:
            impact["estimate_note"] = "No estimate is available for this statement."
            return impact
        sql = analysis.estimate_sql
        # The estimate only uses the WHERE clause, so unused binds must be dropped.
        used = {name: value for name, value in binds.items() if _uses_bind(sql, name)}

        async def work(context: OperationContext) -> int:
            rows = await self._queries.execute_read(context.oracle, connection, sql, used)
            return int(rows.rows[0][0])

        try:
            outcome = await self._operations.run(
                principal, connection.id, CredentialMode.PERSONAL, Capability.DATA_READ,
                "change.estimate", work,
            )  # fmt: skip
            impact["estimated_rows"] = outcome.value
            impact["estimate_note"] = (
                "More than 10000 rows match."
                if outcome.value > 10_000
                else "Estimate only; the final count can differ at execution time."
            )
        except OracleMCPError as exc:
            if exc.code in {"AUDIT_PERSISTENCE_FAILED", "ORACLE_CREDENTIAL_INVALID"}:
                raise
            impact["estimate_note"] = f"The estimate is unavailable ({exc.code})."
        return impact

    async def _run(
        self,
        principal: Principal,
        connection: DatabaseConnection,
        credential: OracleCredential,
        analysis: ChangeAnalysis,
        plan: ChangePlan,
        correlation_id: uuid.UUID,
    ) -> tuple[ApprovalState, int | None, str | None]:
        """Run the statement and classify the outcome without ever retrying it."""
        uncertain = False
        rows: int | None = None
        limits = self._queries.limits(connection)
        try:
            async with (
                self._pools.slot(principal, connection),
                self._pools.acquire(
                    principal,
                    connection,
                    credential,
                    str(correlation_id),
                    analysis.operation.value,
                    call_timeout_seconds=limits.timeout_seconds,
                ) as oracle,
            ):
                references = tuple(
                    reference
                    for reference in analysis.references
                    if not (analysis.operation is Operation.CREATE and reference == analysis.target)
                )
                await self._queries.enforce_resolved_objects(
                    oracle, connection, references, analysis.bare_columns
                )
                # The validation reads above must not leave an open transaction.
                await oracle.rollback()
                cursor = oracle.cursor()
                try:
                    # DDL commits implicitly, so its outcome is uncertain from here on.
                    uncertain = analysis.is_ddl
                    await cursor.execute(analysis.executable_sql, plan.bind_parameters)
                    rows = None if analysis.is_ddl else max(0, cursor.rowcount)
                finally:
                    cursor.close()
                if analysis.is_ddl:
                    return ApprovalState.EXECUTED, None, None
                if plan.max_affected_rows is not None and (rows or 0) > plan.max_affected_rows:
                    await oracle.rollback()
                    return ApprovalState.FAILED, 0, "AFFECTED_ROWS_EXCEEDED"
                uncertain = True
                await oracle.commit()
                return ApprovalState.EXECUTED, rows, None
        except (oracledb.Error, OSError) as exc:
            if uncertain and is_connection_failure(exc):
                return ApprovalState.EXECUTION_UNKNOWN, None, translate(exc).code
            error = translate(exc)
            if error.code == "ORACLE_CREDENTIAL_INVALID" and credential.binding_id:
                await self._credentials.mark_invalid(credential.binding_id, credential.version)
            return ApprovalState.FAILED, 0, _error_label(error)
        except OracleMCPError as exc:
            return ApprovalState.FAILED, 0, _error_label(exc)
        except asyncio.CancelledError:
            state = ApprovalState.EXECUTION_UNKNOWN if uncertain else ApprovalState.FAILED
            return state, None, "CANCELLED"

    async def _complete(
        self,
        request_id: uuid.UUID,
        correlation_id: uuid.UUID,
        state: ApprovalState,
        rows: int | None,
        error: str | None,
    ) -> None:
        now = datetime.now(UTC)
        try:
            async with self._sessions.begin() as session:
                request = await session.get(ApprovalRequest, request_id, with_for_update=True)
                attempt = (
                    await session.execute(
                        select(ExecutionAttempt).where(
                            ExecutionAttempt.correlation_id == correlation_id
                        )
                    )
                ).scalar_one()
                assert request is not None
                request.state = state.value
                request.completed_at = now
                attempt.status = state.value
                attempt.completed_at = now
                attempt.affected_rows = rows
                attempt.sanitized_error = error
        except Exception as exc:
            # Oracle may already have committed. The reservation stays in place, so the
            # operation cannot run again, and cleanup later marks it as unknown.
            logger.error("execution_outcome_lost", correlation_id=str(correlation_id))
            raise OracleMCPError(
                "EXECUTION_OUTCOME_UNKNOWN",
                "The execution outcome could not be recorded; it will not be retried.",
                503,
                details={"correlation_id": str(correlation_id)},
            ) from exc

    async def _transition(
        self,
        principal: Principal,
        request_id: uuid.UUID,
        state: ApprovalState,
        event: str,
        *,
        fingerprint: str | None = None,
        required_state: ApprovalState | None = None,
        side_effect: Any = None,
        correlation_id: uuid.UUID | None = None,
    ) -> None:
        correlation_id = correlation_id or uuid.uuid4()
        failure: OracleMCPError | None = None
        async with self._sessions.begin() as session:
            row = (
                await session.execute(
                    select(ApprovalRequest, ChangePlan, User, DatabaseConnectionRecord)
                    .join(ChangePlan, ChangePlan.id == ApprovalRequest.change_plan_id)
                    .join(User, User.id == ApprovalRequest.requester_id)
                    .join(
                        DatabaseConnectionRecord,
                        DatabaseConnectionRecord.id == ChangePlan.connection_id,
                    )
                    .where(ApprovalRequest.id == request_id)
                    .with_for_update(of=ApprovalRequest)
                )
            ).one_or_none()
            if row is None:
                raise _not_found()
            request, plan, requester, connection_record = row
            connection = self._registry.get(connection_record.connection_id)
            approval = Approval(
                request_id=str(request.id),
                requester_identity=(requester.issuer, requester.subject),
                state=ApprovalState(request.state),
                fingerprint=request.fingerprint,
                expires_at=request.expires_at,
            )
            try:
                if required_state is not None and approval.state is not required_state:
                    raise OracleMCPError(
                        "EXECUTION_CONFLICT", "The request is not in the required state.", 409
                    )
                if (
                    approval.state is ApprovalState.DRAFT
                    and datetime.now(UTC) >= approval.expires_at
                ):
                    raise OracleMCPError(
                        "APPROVAL_EXPIRED", "The approval request has expired.", 409
                    )
                if state is ApprovalState.PENDING_APPROVAL and (
                    principal.stable_key != approval.requester_identity
                ):
                    raise _not_found()
                approval.transition(
                    state,
                    actor_identity=principal.stable_key,
                    presented_fingerprint=fingerprint,
                    allow_self_decision=(
                        not request.independent_required and not connection.approval_required
                    ),
                )
                request.state = state.value
                if side_effect is not None:
                    side_effect(session, request)
            except OracleMCPError as exc:
                failure = exc
                if exc.code == "APPROVAL_EXPIRED":
                    request.state = ApprovalState.EXPIRED.value
        await self._record(
            principal,
            event,
            "denied" if failure else "succeeded",
            connection,
            request,
            plan,
            correlation_id=correlation_id,
            details={"error_code": failure.code} if failure else None,
        )
        if failure is not None:
            METRICS.count("approval_transitions_total", state=state.value, outcome="denied")
            raise failure
        METRICS.count("approval_transitions_total", state=state.value, outcome="succeeded")

    async def _record(
        self,
        principal: Principal,
        event: str,
        outcome: str,
        connection: DatabaseConnection,
        request: ApprovalRequest,
        plan: ChangePlan,
        *,
        correlation_id: uuid.UUID | None = None,
        duration_ms: int | None = None,
        row_count: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        await append_required(
            self._audit,
            AuditRecord(
                event_type=event,
                outcome=outcome,
                correlation_id=correlation_id or uuid.uuid4(),
                principal=principal,
                connection_id=connection.id,
                environment=connection.environment.value,
                credential_mode=CredentialMode.PERSONAL.value,
                operation=plan.operation,
                fingerprint=plan.fingerprint,
                approval_request_id=request.id,
                duration_ms=duration_ms,
                row_count=row_count,
                details={"objects": plan.target_objects, **(details or {})},
            ),
        )

    async def _load(self, session: AsyncSession, request_id: uuid.UUID) -> ChangeView | None:
        row = (
            await session.execute(
                select(ApprovalRequest, ChangePlan, User, DatabaseConnectionRecord)
                .join(ChangePlan, ChangePlan.id == ApprovalRequest.change_plan_id)
                .join(User, User.id == ApprovalRequest.requester_id)
                .join(
                    DatabaseConnectionRecord,
                    DatabaseConnectionRecord.id == ChangePlan.connection_id,
                )
                .where(ApprovalRequest.id == request_id)
            )
        ).one_or_none()
        if row is None:
            return None
        decisions = (
            await session.execute(
                select(ApprovalDecision, User)
                .join(User, User.id == ApprovalDecision.approver_id)
                .where(ApprovalDecision.approval_request_id == request_id)
                .order_by(ApprovalDecision.decided_at)
            )
        ).all()
        attempts = (
            await session.execute(
                select(ExecutionAttempt)
                .where(ExecutionAttempt.approval_request_id == request_id)
                .order_by(ExecutionAttempt.started_at)
            )
        ).scalars()
        return ChangeView(
            request=row[0],
            plan=row[1],
            requester=row[2],
            connection_id=row[3].connection_id,
            environment=row[3].environment,
            decisions=[(item[0], item[1]) for item in decisions],
            attempts=list(attempts),
        )

    async def _list(self, condition: Any, limit: int) -> list[ChangeView]:
        async with self._sessions() as session:
            identifiers = (
                await session.execute(
                    select(ApprovalRequest.id)
                    .where(condition)
                    .order_by(ApprovalRequest.created_at.desc())
                    .limit(limit)
                )
            ).scalars()
            views = [await self._load(session, identifier) for identifier in list(identifiers)]
        return [view for view in views if view is not None]

    @staticmethod
    def _fingerprint(
        requester: tuple[str, str],
        connection: DatabaseConnection,
        credential: OracleCredential,
        sql: str,
        binds: dict[str, Any],
        max_affected_rows: int | None,
    ) -> str:
        return operation_fingerprint(
            connection_id=connection.id,
            credential_binding_id=credential.binding_id or "",
            credential_version=credential.version,
            canonical_sql=sql,
            bind_parameters=binds,
            policy_version=POLICY_VERSION,
            requester="|".join(requester),
            connection_version=connection.configuration_fingerprint,
            max_affected_rows=max_affected_rows,
        )


def _uses_bind(sql: str, name: str) -> bool:
    return re.search(rf":{re.escape(name)}\b", sql, re.IGNORECASE) is not None


def _error_label(error: OracleMCPError) -> str:
    code = error.details.get("oracle_code")
    return f"{error.code} ({code})" if code else error.code


def _not_found() -> OracleMCPError:
    return OracleMCPError("REQUEST_NOT_FOUND", "The change request was not found.", 404)
