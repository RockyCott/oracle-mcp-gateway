"""Approval state machine on real PostgreSQL. Oracle itself is covered by the e2e suite."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import update

from oracle_mcp.container import Container
from oracle_mcp.domain.approvals import ApprovalState
from oracle_mcp.domain.credentials import CredentialPersistence
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.postgres.models import ApprovalRequest, ChangePlan

Make = Callable[..., Principal]
SQL = "INSERT INTO academic.students (code, full_name) VALUES (:code, :name)"


async def prepared(container: Container, requester: Principal, monkeypatch: Any) -> uuid.UUID:
    """INSERT needs no Oracle estimate, so preparation only touches PostgreSQL."""
    identity = await container.identities.login(requester)
    await container.credentials.store(
        requester, identity.user_id, container.registry.get("oracle-production"), "ADA",
        "synthetic", CredentialPersistence.PERSISTED, session_id=requester.session_id,
    )  # fmt: skip
    view = await container.changes.prepare(
        requester, identity.user_id, "oracle-production", SQL,
        {"code": "S9", "name": "Synthetic"}, "Integration test change", None,
    )  # fmt: skip
    return view.request.id


async def approver(container: Container, make: Make) -> tuple[Principal, uuid.UUID]:
    principal = make("alan", roles=frozenset({"oracle-approver"}), browser=True)
    return principal, (await container.identities.login(principal)).user_id


async def test_only_an_independent_browser_approver_decides(
    container: Container, make_principal: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    ada = make_principal()
    request_id = await prepared(container, ada, monkeypatch)
    changes = container.changes
    other, other_id = await approver(container, make_principal)
    with pytest.raises(OracleMCPError):  # still a draft
        await changes.decide(other, other_id, request_id, approve=True, reason="")
    await changes.submit(ada, request_id)
    own_browser = make_principal(
        "ada", roles=frozenset({"oracle-approver", "oracle-production-user"}), browser=True
    )
    ada_id = (await container.identities.login(own_browser)).user_id
    bearer = make_principal("alan", roles=frozenset({"oracle-approver"}))
    unrelated = make_principal("eve", roles=frozenset({"oracle-user"}), browser=True)
    eve_id = (await container.identities.login(unrelated)).user_id
    for actor, actor_id in ((own_browser, ada_id), (bearer, other_id), (unrelated, eve_id)):
        with pytest.raises(OracleMCPError):
            await changes.decide(actor, actor_id, request_id, approve=True, reason="")
    with pytest.raises(OracleMCPError):  # a rejection needs a reason
        await changes.decide(other, other_id, request_id, approve=False, reason=" ")
    results = await asyncio.gather(
        *(changes.decide(other, other_id, request_id, approve=True, reason="ok") for _ in range(3)),
        return_exceptions=True,
    )
    assert sum(not isinstance(item, BaseException) for item in results) == 1


async def test_requests_are_private(
    container: Container, make_principal: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    request_id = await prepared(container, make_principal(), monkeypatch)
    eve = make_principal("eve")
    await container.identities.login(eve)
    for operation in (
        container.changes.get(eve, request_id),
        container.changes.submit(eve, request_id),
        container.changes.cancel(eve, request_id),
        container.changes.execute(eve, request_id),
    ):
        with pytest.raises(OracleMCPError):
            await operation


async def approved(container: Container, make: Make, monkeypatch: Any) -> tuple[Any, uuid.UUID]:
    ada = make()
    request_id = await prepared(container, ada, monkeypatch)
    await container.changes.submit(ada, request_id)
    other, other_id = await approver(container, make)
    await container.changes.decide(other, other_id, request_id, approve=True, reason="ok")
    return ada, request_id


async def test_execution_stays_disabled_by_default(
    container: Container, make_principal: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    ada, request_id = await approved(container, make_principal, monkeypatch)
    with pytest.raises(OracleMCPError):
        await container.changes.execute(ada, request_id)
    assert (await container.changes.get(ada, request_id)).state is ApprovalState.APPROVED


@pytest.mark.parametrize("tampering", ["sql", "binds", "rows", "credential", "expired"])
async def test_any_difference_from_the_approval_blocks_execution(
    container: Container,
    make_principal: Make,
    monkeypatch: pytest.MonkeyPatch,
    tampering: str,
) -> None:
    ada, request_id = await approved(container, make_principal, monkeypatch)
    object.__setattr__(container.settings, "enable_production_execution", True)
    executed: list[str] = []

    async def never(*_: Any, **__: Any) -> Any:
        executed.append("ran")
        return ApprovalState.EXECUTED, 1, None

    monkeypatch.setattr(type(container.changes), "_run", never)
    if tampering == "credential":
        identity = await container.identities.resolve(ada)
        await container.credentials.store(
            ada, identity.user_id, container.registry.get("oracle-production"), "ADA",
            "new-password", CredentialPersistence.PERSISTED, session_id=ada.session_id,
        )  # fmt: skip
    else:
        async with container.sessions.begin() as session:
            if tampering == "expired":
                await session.execute(
                    update(ApprovalRequest).values(expires_at=datetime.now(UTC) - timedelta(1))
                )
            values = {
                "sql": {"sql_text": "DELETE FROM academic.students WHERE code = :code"},
                "binds": {"bind_parameters": {"code": "S1", "name": "Forged"}},
                "rows": {"max_affected_rows": 999_999},
            }.get(tampering)
            if values is not None:
                await session.execute(update(ChangePlan).values(values))
    with pytest.raises(OracleMCPError):
        await container.changes.execute(ada, request_id)
    assert executed == []


async def test_concurrent_execution_runs_once_and_never_replays(
    container: Container, make_principal: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    ada, request_id = await approved(container, make_principal, monkeypatch)
    object.__setattr__(container.settings, "enable_production_execution", True)
    executed: list[str] = []

    async def run(*_: Any, **__: Any) -> Any:
        executed.append("ran")
        await asyncio.sleep(0.2)
        return ApprovalState.EXECUTION_UNKNOWN, None, "DATABASE_UNAVAILABLE"

    monkeypatch.setattr(type(container.changes), "_run", run)
    await asyncio.gather(
        *(container.changes.execute(ada, request_id) for _ in range(4)), return_exceptions=True
    )
    assert executed == ["ran"]
    with pytest.raises(OracleMCPError):
        await container.changes.execute(ada, request_id)
    assert (await container.changes.get(ada, request_id)).state is ApprovalState.EXECUTION_UNKNOWN
    admin = make_principal("root", roles=frozenset({"oracle-administrator"}), browser=True)
    admin_id = (await container.identities.login(admin)).user_id
    await container.changes.reconcile(
        admin, admin_id, request_id, executed=False, reason="Row verified as absent"
    )
    assert (await container.changes.get(ada, request_id)).state is ApprovalState.FAILED
