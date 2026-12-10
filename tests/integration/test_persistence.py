from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text, update
from sqlalchemy.exc import DBAPIError

from oracle_mcp.application.maintenance import cleanup_expired, rotate_encryption
from oracle_mcp.application.session_service import WebSessionService
from oracle_mcp.container import Container
from oracle_mcp.domain.credentials import CredentialMode, CredentialPersistence, CredentialState
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.encryption import CredentialCipher
from oracle_mcp.infrastructure.postgres.models import CredentialBinding, WebSession
from oracle_mcp.infrastructure.postgres.repositories import AuditFilter, AuditRecord

Make = Callable[..., Principal]


async def store(
    container: Container,
    principal: Principal,
    connection_id: str = "oracle-develop",
    *,
    persistence: CredentialPersistence = CredentialPersistence.PERSISTED,
    password: str = "synthetic-password",
) -> uuid.UUID:
    identity = await container.identities.login(principal)
    return uuid.UUID(
        await container.credentials.store(
            principal,
            identity.user_id,
            container.registry.get(connection_id),
            "ADA",
            password,
            persistence,
            session_id=principal.session_id,
        )
    )


async def scalar(container: Container, sql: str) -> object:
    async with container.engine.connect() as connection:
        return (await connection.execute(text(sql))).scalar_one()


async def test_credentials_are_encrypted_and_isolated(
    container: Container, make_principal: Make
) -> None:
    ada, eve = make_principal("ada"), make_principal("eve")
    await store(container, ada)
    await container.identities.login(eve)
    dump = str(await scalar(container, "SELECT credential_bindings::text FROM credential_bindings"))
    assert "synthetic-password" not in dump
    develop = container.registry.get("oracle-develop")
    resolved = await container.credentials.resolve(ada, develop, CredentialMode.AUTO)
    assert resolved.password.get_secret_value() == "synthetic-password"
    with pytest.raises(OracleMCPError) as error:
        await container.credentials.resolve(eve, develop, CredentialMode.AUTO)
    assert error.value.code == "ORACLE_ACCOUNT_LINK_REQUIRED"


async def test_session_credentials_belong_to_one_session(
    container: Container, make_principal: Make
) -> None:
    first = make_principal(session_id="one")
    second = make_principal(session_id="two")
    await store(container, first, persistence=CredentialPersistence.SESSION, password="first")
    develop = container.registry.get("oracle-develop")
    with pytest.raises(OracleMCPError):
        await container.credentials.resolve(second, develop, CredentialMode.AUTO)
    await store(container, second, persistence=CredentialPersistence.SESSION, password="second")
    resolved = await container.credentials.resolve(first, develop, CredentialMode.AUTO)
    assert resolved.password.get_secret_value() == "first"
    await container.credentials.revoke_session("one")
    with pytest.raises(OracleMCPError):
        await container.credentials.resolve(first, develop, CredentialMode.AUTO)


async def test_remembered_password_is_shared_across_sessions_with_optional_expiry(
    container: Container, make_principal: Make
) -> None:
    first, second = make_principal(session_id="one"), make_principal(session_id="two")
    connection = container.registry.get("oracle-develop")
    binding = await store(container, first, persistence=CredentialPersistence.UNTIL_REVOKED)
    await container.credentials.revoke_session("one")
    assert (await container.credentials.statuses(second, [connection]))[0].expires_at is None
    resolved = await container.credentials.resolve(second, connection, CredentialMode.PERSONAL)
    assert resolved.binding_id == str(binding)

    assert await store(container, first, persistence=CredentialPersistence.PERSISTED) == binding
    status = (await container.credentials.statuses(second, [connection]))[0]
    assert status.expires_at is not None and status.validated_at is not None
    assert status.expires_at - status.validated_at == timedelta(days=30)
    async with container.sessions.begin() as session:
        await session.execute(
            update(CredentialBinding)
            .where(CredentialBinding.id == binding)
            .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    with pytest.raises(OracleMCPError) as expired:
        await container.credentials.resolve(second, connection, CredentialMode.PERSONAL)
    assert expired.value.code == "ORACLE_CREDENTIAL_INVALID"
    report = await cleanup_expired(container.settings, container.sessions)
    assert report.removed["expired_credential_passwords"] == 1
    assert (await container.credentials.statuses(second, [connection]))[0].status == "expired"


async def test_auto_mode_never_falls_back_after_invalidation_or_revocation(
    container: Container, make_principal: Make
) -> None:
    ada = make_principal()
    production = container.registry.get("oracle-production")
    resolve = container.credentials.resolve
    await container.identities.login(ada)
    shared = await resolve(ada, production, CredentialMode.AUTO)
    assert shared.mode is CredentialMode.SHARED_READONLY
    binding = await store(container, ada, "oracle-production")
    first = await resolve(ada, production, CredentialMode.AUTO)
    assert first.mode is CredentialMode.PERSONAL
    assert await store(container, ada, "oracle-production", password="new") == binding
    assert not await container.credentials.mark_invalid(str(binding), first.version)
    refreshed = await resolve(ada, production, CredentialMode.AUTO)
    assert refreshed.password.get_secret_value() == "new"
    assert await container.credentials.mark_invalid(str(binding), refreshed.version)
    with pytest.raises(OracleMCPError) as error:
        await resolve(ada, production, CredentialMode.AUTO)
    assert error.value.code == "ORACLE_CREDENTIAL_INVALID"
    binding = await store(container, ada, "oracle-production")
    await container.credentials.revoke(ada, binding)
    with pytest.raises(OracleMCPError) as error:
        await resolve(ada, production, CredentialMode.AUTO)
    assert error.value.code == "ORACLE_CREDENTIAL_REVOKED"
    explicit = await resolve(ada, production, CredentialMode.SHARED_READONLY)
    assert explicit.mode is CredentialMode.SHARED_READONLY
    await container.credentials.remove(ada, binding)
    assert (await resolve(ada, production, CredentialMode.AUTO)).username == "MCP_READONLY"


async def test_only_the_owner_can_revoke(container: Container, make_principal: Make) -> None:
    binding = await store(container, make_principal("ada"))
    eve = make_principal("eve")
    await container.identities.login(eve)
    with pytest.raises(OracleMCPError):
        await container.credentials.revoke(eve, binding)


async def test_encryption_rotation_keeps_credentials_usable(
    container: Container, make_principal: Make
) -> None:
    ada = make_principal()
    await store(container, ada)
    develop = container.registry.get("oracle-develop")
    before = await container.credentials.resolve(ada, develop, CredentialMode.AUTO)
    old = container.settings.resolve_secret("encryption_keys")
    rotated = CredentialCipher(f"new:{Fernet.generate_key().decode()},{old}")
    assert (await rotate_encryption(container.sessions, rotated, dry_run=True))["credentials"] == 1
    key = "SELECT DISTINCT encryption_key_id FROM credential_bindings"
    assert await scalar(container, key) == "test-1"
    counts = await rotate_encryption(container.sessions, rotated)
    assert counts["credentials"] == 1 and counts["connections"] == 2
    assert await scalar(container, key) == "new"
    assert (await rotate_encryption(container.sessions, rotated))["credentials"] == 0
    with pytest.raises(OracleMCPError):
        await container.credentials.resolve(ada, develop, CredentialMode.AUTO)
    stored = await scalar(container, "SELECT credential_version FROM credential_bindings")
    assert before.version == stored


async def test_audit_is_append_only(container: Container, make_principal: Make) -> None:
    principal = make_principal()
    await container.audit.append(
        AuditRecord("query.executed", "succeeded", uuid.uuid4(), principal, row_count=1)
    )
    for statement in (
        "UPDATE audit_events SET outcome = 'forged'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ):
        with pytest.raises(DBAPIError):
            async with container.engine.begin() as connection:
                await connection.execute(text(statement))
    _, total = await container.audit.search(AuditFilter(user="ada"), limit=10)
    assert total == 1
    report = await cleanup_expired(container.settings, container.sessions, purge_audit=True)
    assert report.removed["audit_events"] == 0


async def test_browser_sessions_expire_idle_and_absolute(
    container: Container, make_principal: Make
) -> None:
    principal = make_principal(browser=True)
    identity = await container.identities.login(principal)
    service = WebSessionService(
        container.settings.model_copy(update={"web_session_idle_ttl": 1_800}), container.sessions
    )
    token = await service.create(principal, identity.user_id, "agent")
    loaded = await service.load(token)
    assert loaded is not None and loaded.principal == principal
    assert len(loaded.csrf) == 64
    assert await service.load(token + "x") is None
    assert token not in str(await scalar(container, "SELECT web_sessions::text FROM web_sessions"))
    past = datetime.now(UTC) - timedelta(days=1)
    for column in ("last_seen_at", "expires_at", "revoked_at"):
        token = await service.create(principal, identity.user_id, None)
        async with container.sessions.begin() as session:
            await session.execute(update(WebSession).values({column: past}))
        assert await service.load(token) is None


async def test_remembered_browser_session_has_no_fixed_or_idle_expiry(
    container: Container, make_principal: Make
) -> None:
    principal = make_principal(browser=True)
    identity = await container.identities.login(principal)
    service = container.web_sessions
    token = await service.create(principal, identity.user_id, "agent")
    async with container.sessions.begin() as session:
        await session.execute(
            update(WebSession).values(last_seen_at=datetime.now(UTC) - timedelta(days=60))
        )
    loaded = await service.load(token)
    assert loaded is not None and loaded.expires_at is None
    assert await service.revoke(identity.user_id, loaded.id)
    assert await service.load(token) is None


async def test_disabled_user_is_denied_immediately(
    container: Container, make_principal: Make
) -> None:
    admin = make_principal("root", roles=frozenset({"oracle-administrator"}), browser=True)
    actor = await container.identities.login(admin)
    user = await container.identities.login(make_principal("ada"))
    await container.admin.set_roles(admin, actor.user_id, user.user_id, {"oracle-auditor"})
    resolved = await container.identities.resolve(make_principal("ada"))
    assert "oracle-auditor" in resolved.principal.roles
    with pytest.raises(OracleMCPError):
        await container.admin.set_roles(admin, actor.user_id, actor.user_id, {"oracle-approver"})
    await container.admin.set_enabled(admin, actor.user_id, user.user_id, enabled=False)
    with pytest.raises(OracleMCPError) as error:
        await container.identities.resolve(make_principal("ada"))
    assert error.value.code == "ACCOUNT_DISABLED"


async def test_bearer_tokens_cannot_administer(container: Container, make_principal: Make) -> None:
    caller = make_principal("root", roles=frozenset({"oracle-administrator"}))
    actor = await container.identities.login(caller)
    with pytest.raises(OracleMCPError):
        await container.admin.users(caller, None, limit=10)
    with pytest.raises(OracleMCPError):
        await container.admin.set_enabled(caller, actor.user_id, uuid.uuid4(), enabled=False)


async def test_throttling_is_durable(container: Container) -> None:
    for _ in range(3):
        await container.throttle.hit("login", "ada")
    with pytest.raises(OracleMCPError) as error:
        await container.throttle.hit("login", "ADA ")
    assert error.value.code == "RATE_LIMIT_EXCEEDED"
    await container.throttle.hit("login", "other")
    await container.throttle.clear("login", "ada")
    await container.throttle.hit("login", "ada")


async def test_login_transactions_are_encrypted_and_single_use(container: Container) -> None:
    token = "t" * 40
    await container.transactions.add(token, "oidc", "secret-payload", ttl_seconds=60)
    dump = str(await scalar(container, "SELECT login_transactions::text FROM login_transactions"))
    assert "secret-payload" not in dump and token not in dump
    assert await container.transactions.consume(token, "oauth") is None
    results = await asyncio.gather(
        *(container.transactions.consume(token, "oidc") for _ in range(5))
    )
    assert sum(item is not None for item in results) == 1


async def test_link_challenges_are_bound_to_identity_and_single_use(
    container: Container, make_principal: Make
) -> None:
    ada, eve = make_principal("ada"), make_principal("eve")
    for item in (ada, eve):
        await container.identities.login(item)
    link = await container.accounts.request_link(ada, "oracle-develop")
    token = link.url.rsplit("/", 1)[1]
    assert token not in str(
        await scalar(container, "SELECT account_link_challenges::text FROM account_link_challenges")
    )
    await container.accounts.inspect(ada, token)
    with pytest.raises(OracleMCPError):
        await container.accounts.inspect(eve, token)


async def test_changed_target_quarantines_credentials(
    container: Container, make_principal: Make
) -> None:
    ada = make_principal()
    await store(container, ada)
    develop = container.registry.get("oracle-develop")
    moved = develop.model_copy(update={"host": "another.invalid"})
    with pytest.raises(OracleMCPError):
        await container.credentials.resolve(ada, moved, CredentialMode.AUTO)
    statuses = await container.credentials.statuses(ada, [develop])
    assert statuses[0].status is CredentialState.VALID


async def test_web_sessions_are_revoked_only_by_their_owner(
    container: Container, make_principal: Make
) -> None:
    ada, eve = make_principal("ada", browser=True), make_principal("eve", browser=True)
    ada_id = (await container.identities.login(ada)).user_id
    eve_id = (await container.identities.login(eve)).user_id
    service = container.web_sessions
    first, second = [await service.create(ada, ada_id, None) for _ in range(2)]
    current = await service.load(first)
    assert current is not None
    assert not await service.revoke(eve_id, current.id)
    assert await service.revoke_all(ada_id, keep=current.id) == 1
    assert await service.load(second) is None
    assert await service.revoke(ada_id, current.id)
    assert await service.load(first) is None


async def test_only_an_administrator_revokes_the_credentials_of_another_user(
    container: Container, make_principal: Make
) -> None:
    ada = make_principal("ada")
    await store(container, ada)
    ada_id = (await container.identities.login(ada)).user_id
    for actor in (
        make_principal("eve", roles=frozenset({"oracle-user"}), browser=True),
        make_principal("root", roles=frozenset({"oracle-administrator"})),
    ):
        with pytest.raises(OracleMCPError):
            await container.accounts.admin_revoke_user(actor, ada_id)
    admin = make_principal("root", roles=frozenset({"oracle-administrator"}), browser=True)
    assert await container.accounts.admin_revoke_user(admin, ada_id) == 1
    with pytest.raises(OracleMCPError, match="revoked"):
        await container.credentials.resolve(
            ada, container.registry.get("oracle-develop"), CredentialMode.AUTO
        )
