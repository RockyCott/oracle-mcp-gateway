from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import replace

import pytest
from sqlalchemy import func, select, text

from oracle_mcp.container import Container
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.postgres.models import AuditEvent, ClientAccess


async def test_four_chats_reuse_one_user_client_target_record(
    container: Container, make_principal: Callable[..., Principal]
) -> None:
    original = replace(make_principal(), client_id="claude")
    identity = await container.identities.login(original)
    await asyncio.gather(
        *(
            container.client_accesses.observe(
                replace(original, session_id=f"chat-{index}"), identity.user_id, "oracle-develop"
            )
            for index in range(4)
        )
    )
    accesses = await container.client_accesses.list_for_user(identity.user_id)
    assert len(accesses) == 1
    assert accesses[0].client_id == "claude"
    first_seen = accesses[0].created_at
    await container.client_accesses.rename(original, identity.user_id, accesses[0].id, "Claude")
    await container.client_accesses.observe(original, identity.user_id, "oracle-develop")
    updated = (await container.client_accesses.list_for_user(identity.user_id))[0]
    assert updated.id == accesses[0].id
    assert updated.created_at == first_seen
    assert updated.label == "Claude"
    assert updated.last_seen_at >= accesses[0].last_seen_at


async def test_grouping_never_merges_users_clients_or_databases(
    container: Container, make_principal: Callable[..., Principal]
) -> None:
    ada = replace(make_principal(), client_id="claude")
    alan = replace(make_principal("alan"), client_id="claude")
    ada_id = (await container.identities.login(ada)).user_id
    alan_id = (await container.identities.login(alan)).user_id
    await container.client_accesses.observe(ada, ada_id, "oracle-develop")
    await container.client_accesses.observe(ada, ada_id, "oracle-production")
    await container.client_accesses.observe(
        replace(ada, client_id="codex"), ada_id, "oracle-develop"
    )
    await container.client_accesses.observe(alan, alan_id, "oracle-develop")
    assert len(await container.client_accesses.list_for_user(ada_id)) == 3
    assert len(await container.client_accesses.list_for_user(alan_id)) == 1
    access = (await container.client_accesses.list_for_user(ada_id))[0]
    with pytest.raises(OracleMCPError, match="not found"):
        await container.client_accesses.rename(alan, alan_id, access.id, "forged")
    async with container.sessions() as session:
        assert (await session.execute(select(func.count(ClientAccess.id)))).scalar_one() == 4


async def test_label_update_and_audit_commit_atomically(
    container: Container, make_principal: Callable[..., Principal]
) -> None:
    principal = replace(make_principal(), client_id="codex")
    identity = await container.identities.login(principal)
    await container.client_accesses.observe(principal, identity.user_id, "oracle-develop")
    access = (await container.client_accesses.list_for_user(identity.user_id))[0]
    await container.client_accesses.rename(
        principal, identity.user_id, access.id, "Sample Assistant"
    )
    async with container.sessions() as session:
        events = (
            (
                await session.execute(
                    select(AuditEvent).where(AuditEvent.event_type == "client.label_changed")
                )
            )
            .scalars()
            .all()
        )
        assert len(events) == 1
        assert events[0].details == {"access_id": str(access.id)}
    # A database-side audit failure must roll the display-label update back too.
    async with container.engine.begin() as connection:
        await connection.execute(
            text("""
            CREATE FUNCTION reject_client_audit() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.event_type = 'client.label_changed' THEN
                    RAISE EXCEPTION 'synthetic audit failure';
                END IF;
                RETURN NEW;
            END $$
        """)
        )
        await connection.execute(
            text("""
            CREATE TRIGGER reject_client_audit BEFORE INSERT ON audit_events
            FOR EACH ROW EXECUTE FUNCTION reject_client_audit()
        """)
        )
    try:
        with pytest.raises(OracleMCPError) as failure:
            await container.client_accesses.rename(principal, identity.user_id, access.id, "lost")
        assert failure.value.code == "AUDIT_PERSISTENCE_FAILED"
        assert (await container.client_accesses.list_for_user(identity.user_id))[
            0
        ].label == "Sample Assistant"
    finally:
        async with container.engine.begin() as connection:
            await connection.execute(text("DROP TRIGGER reject_client_audit ON audit_events"))
            await connection.execute(text("DROP FUNCTION reject_client_audit()"))


@pytest.mark.parametrize(
    "client_id,browser", [(None, False), ("", False), ("x" * 256, False), ("claude", True)]
)
async def test_unverified_or_browser_context_cannot_create_mcp_access(
    container: Container,
    make_principal: Callable[..., Principal],
    client_id: str | None,
    browser: bool,
) -> None:
    principal = replace(make_principal(browser=browser), client_id=client_id)
    identity = await container.identities.login(principal)
    with pytest.raises(OracleMCPError):
        await container.client_accesses.observe(principal, identity.user_id, "oracle-develop")
    assert await container.client_accesses.list_for_user(identity.user_id) == []


@pytest.mark.parametrize("label", [" ", "x" * 81, "bad\nlabel"])
async def test_invalid_labels_are_rejected(
    container: Container, make_principal: Callable[..., Principal], label: str
) -> None:
    principal = replace(make_principal(), client_id="claude")
    identity = await container.identities.login(principal)
    await container.client_accesses.observe(principal, identity.user_id, "oracle-develop")
    access = (await container.client_accesses.list_for_user(identity.user_id))[0]
    with pytest.raises(OracleMCPError):
        await container.client_accesses.rename(principal, identity.user_id, access.id, label)
