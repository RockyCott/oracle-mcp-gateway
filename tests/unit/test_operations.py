"""The audited read path: no audit, no Oracle; no outcome audit, no result."""

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import oracledb
import pytest
from pydantic import SecretStr

from oracle_mcp.application.authorization import AuthorizationService, Capability
from oracle_mcp.application.operations import OperationContext, OracleOperations
from oracle_mcp.application.query_service import QueryService
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.config.settings import Settings
from oracle_mcp.domain.connections import CredentialStrategy, DatabaseConnection, Environment
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.domain.sql import SQLValidator
from oracle_mcp.infrastructure.oracle.manager import OracleCredential
from oracle_mcp.infrastructure.postgres.repositories import AuditRecord


class FakeCursor:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    async def execute(self, sql: str) -> None:
        self.log.append(sql)

    def close(self) -> None:
        return None


class FakeOracle:
    def __init__(self) -> None:
        self.statements: list[str] = []

    def cursor(self) -> FakeCursor:
        return FakeCursor(self.statements)


class FakePools:
    def __init__(self) -> None:
        self.oracle = FakeOracle()
        self.acquired = 0

    @asynccontextmanager
    async def slot(self, *_: Any) -> AsyncIterator[None]:
        yield

    @asynccontextmanager
    async def acquire(self, *_: Any, **__: Any) -> AsyncIterator[FakeOracle]:
        self.acquired += 1
        yield self.oracle

    async def invalidate_binding(self, *_: Any) -> None:
        return None


class FakeCredentials:
    def __init__(self) -> None:
        self.invalid: list[str] = []

    async def resolve(self, *_: Any) -> OracleCredential:
        return OracleCredential(
            "ada", SecretStr("not-real"), CredentialMode.PERSONAL, str(uuid.uuid4()), 1
        )

    async def mark_invalid(self, binding_id: str, version: int) -> bool:
        self.invalid.append(binding_id)
        return True

    async def mark_used(self, _: str) -> None:
        return None


class FakeAudit:
    def __init__(self, fail_on: str | None = None) -> None:
        self.fail_on = fail_on
        self.records: list[AuditRecord] = []

    async def append(self, record: AuditRecord) -> None:
        if record.outcome == self.fail_on:
            raise RuntimeError("database unavailable")
        self.records.append(record)


def principal(*, roles: frozenset[str] = frozenset({"oracle-user"})) -> Principal:
    return Principal(
        internal_id=uuid.uuid4(),
        provider=AuthenticationProvider.KEYCLOAK,
        external_subject="subject",
        authority="issuer",
        display_name="Ada",
        roles=roles,
        scopes=frozenset({"oracle:read"}),
    )


def build(audit: FakeAudit) -> tuple[OracleOperations, FakePools, FakeCredentials]:
    connection = DatabaseConnection(
        id="oracle-develop",
        display_name="Develop",
        environment=Environment.DEVELOP,
        host="oracle.invalid",
        service_name="TEST",
        credential_strategy=CredentialStrategy.PERSONAL,
    )
    pools, credentials = FakePools(), FakeCredentials()
    settings = Settings(environment="test", _env_file=None)
    operations = OracleOperations(
        ConnectionRegistry([connection]),
        AuthorizationService(),
        credentials,  # type: ignore[arg-type]
        pools,  # type: ignore[arg-type]
        QueryService(settings, SQLValidator()),
        audit,  # type: ignore[arg-type]
    )
    return operations, pools, credentials


async def run(operations: OracleOperations, caller: Principal, work: Any) -> Any:
    return await operations.run(
        caller,
        "oracle-develop",
        CredentialMode.AUTO,
        Capability.DATA_READ,
        "query.executed",
        work,
    )


async def one(context: OperationContext) -> int:
    context.row_count = 1
    return 1


async def test_read_is_audited_before_and_after_inside_a_read_only_transaction() -> None:
    audit = FakeAudit()
    operations, pools, _ = build(audit)
    outcome = await run(operations, principal(), one)
    assert outcome.value == 1
    assert [record.outcome for record in audit.records] == ["started", "succeeded"]
    assert audit.records[0].correlation_id == audit.records[1].correlation_id
    assert audit.records[1].row_count == 1
    assert pools.oracle.statements == ["SET TRANSACTION READ ONLY"]


async def test_audit_failure_prevents_oracle_execution() -> None:
    operations, pools, _ = build(FakeAudit(fail_on="started"))
    with pytest.raises(OracleMCPError) as error:
        await run(operations, principal(), one)
    assert error.value.code == "AUDIT_PERSISTENCE_FAILED"
    assert pools.acquired == 0


async def test_result_is_withheld_when_its_outcome_cannot_be_audited() -> None:
    operations, pools, _ = build(FakeAudit(fail_on="succeeded"))
    with pytest.raises(OracleMCPError) as error:
        await run(operations, principal(), one)
    assert error.value.code == "AUDIT_PERSISTENCE_FAILED"
    assert pools.acquired == 1


async def test_denied_callers_are_audited_without_touching_oracle() -> None:
    audit = FakeAudit()
    operations, pools, _ = build(audit)
    with pytest.raises(OracleMCPError) as error:
        await run(operations, principal(roles=frozenset()), one)
    assert error.value.code == "INSUFFICIENT_SCOPE"
    assert [record.outcome for record in audit.records] == ["denied"]
    assert pools.acquired == 0


async def test_unreachable_target_is_retryable_and_audited() -> None:
    audit = FakeAudit()
    operations, _, _ = build(audit)

    async def broken(_: OperationContext) -> None:
        raise OSError("name resolution failed")

    with pytest.raises(OracleMCPError) as error:
        await run(operations, principal(), broken)
    assert error.value.code == "DATABASE_UNAVAILABLE" and error.value.retryable
    assert audit.records[-1].outcome == "failed"


async def test_timeout_is_classified() -> None:
    operations, _, _ = build(FakeAudit())

    async def slow(_: OperationContext) -> None:
        raise TimeoutError

    with pytest.raises(OracleMCPError) as error:
        await run(operations, principal(), slow)
    assert error.value.code == "EXECUTION_TIMEOUT"


async def test_rejected_credential_is_marked_invalid() -> None:
    operations, _, credentials = build(FakeAudit())

    class Detail:
        code = 1017
        full_code = "ORA-01017"
        is_session_dead = False

    async def rejected(_: OperationContext) -> None:
        raise oracledb.DatabaseError(Detail())

    with pytest.raises(OracleMCPError) as error:
        await run(operations, principal(), rejected)
    assert error.value.code == "ORACLE_CREDENTIAL_INVALID"
    assert len(credentials.invalid) == 1
