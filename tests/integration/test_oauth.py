from __future__ import annotations

import asyncio
import re
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from mcp.server.auth.provider import AuthorizationParams, AuthorizeError, TokenError
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl
from sqlalchemy import update

from oracle_mcp.application.maintenance import cleanup_expired
from oracle_mcp.container import Container
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.auth import build_auth_provider, principal_from_access_token
from oracle_mcp.infrastructure.oauth_provider import PostgresOAuthProvider, oracle_login_principal
from oracle_mcp.infrastructure.postgres.models import OAuthGrant, OAuthTokenRecord
from oracle_mcp.main import create_app

CALLBACK = "http://127.0.0.1:9191/callback"


def provider_for(container: Container) -> PostgresOAuthProvider:
    provider = build_auth_provider(container.settings, container.registry, container.sessions)
    assert isinstance(provider, PostgresOAuthProvider)
    return provider


def client(identifier: str = "client-1") -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id=identifier, client_name="Test", redirect_uris=[AnyUrl(CALLBACK)],
        scope="openid oracle:read",
    )  # fmt: skip


def login() -> Principal:
    return oracle_login_principal(
        public_base_url="http://localhost:8000", connection_id="oracle-develop",
        oracle_username="ADA", roles=frozenset({"oracle-user"}),
        scopes=frozenset(), scope_limited=True,
    )  # fmt: skip


def params(resource: str | None = "http://localhost:8000/mcp") -> AuthorizationParams:
    return AuthorizationParams(
        state="state-1", scopes=["openid", "oracle:read"], code_challenge="challenge",
        redirect_uri=AnyUrl(CALLBACK), redirect_uri_provided_explicitly=True, resource=resource,
    )  # fmt: skip


async def code_for(
    provider: PostgresOAuthProvider, container: Container, *, ttl_seconds: int | None = None
) -> tuple[str, Principal]:
    await provider.register_client(client())
    url = await provider.authorize(client(), params())
    transaction = parse_qs(urlparse(url).query)["tx"][0]
    principal = login()
    identity = await container.identities.login(principal)
    location = await provider.complete_authorization(
        transaction, principal, identity.user_id, refresh_ttl_seconds=ttl_seconds
    )
    assert location is not None
    again = await provider.complete_authorization(transaction, principal, identity.user_id)
    assert again is None
    return parse_qs(urlparse(location).query)["code"][0], principal


async def tokens_for(
    provider: PostgresOAuthProvider, container: Container
) -> tuple[OAuthToken, str, Principal]:
    code, principal = await code_for(provider, container)
    loaded = await provider.load_authorization_code(client(), code)
    assert loaded is not None
    return await provider.exchange_authorization_code(client(), loaded), code, principal


async def test_code_flow_survives_a_restart(container: Container) -> None:
    tokens, _, principal = await tokens_for(provider_for(container), container)
    restarted = provider_for(container)
    access = await restarted.load_access_token(tokens.access_token)
    assert access is not None
    mapped = principal_from_access_token(access, container.settings.auth_provider)
    assert mapped.stable_key == principal.stable_key
    assert mapped.session_id == principal.session_id
    assert mapped.scopes == {"openid", "oracle:read"}


async def test_concurrent_exchange_has_one_winner(container: Container) -> None:
    provider = provider_for(container)
    code, _ = await code_for(provider, container)
    loaded = await provider.load_authorization_code(client(), code)
    assert loaded is not None
    results = await asyncio.gather(
        *(provider.exchange_authorization_code(client(), loaded) for _ in range(4)),
        return_exceptions=True,
    )
    assert sum(isinstance(item, OAuthToken) for item in results) == 1
    assert sum(isinstance(item, TokenError) for item in results) == 3


async def test_code_replay_revokes_the_family_and_its_credentials(container: Container) -> None:
    provider = provider_for(container)
    revoked: list[str] = []

    async def listener(session_id: str, reason: str) -> None:
        revoked.append(session_id)

    provider.on_session_revoked(listener)
    tokens, code, principal = await tokens_for(provider, container)
    assert await provider.load_authorization_code(client(), code) is None
    assert await provider.load_access_token(tokens.access_token) is None
    assert revoked == [principal.session_id]


async def test_refresh_rotation_detects_replay(container: Container) -> None:
    provider = provider_for(container)
    tokens, _, _ = await tokens_for(provider, container)
    assert tokens.refresh_token is not None
    refresh = await provider.load_refresh_token(client(), tokens.refresh_token)
    assert refresh is not None
    with pytest.raises(TokenError):
        await provider.exchange_refresh_token(client(), refresh, ["oracle:change"])
    rotated = await provider.exchange_refresh_token(client(), refresh, ["oracle:read"])
    assert rotated.refresh_token not in {None, tokens.refresh_token}
    assert await provider.load_refresh_token(client(), tokens.refresh_token) is None
    assert await provider.load_access_token(rotated.access_token) is None


async def test_tokens_are_bound_to_their_client(container: Container) -> None:
    provider = provider_for(container)
    tokens, _, _ = await tokens_for(provider, container)
    await provider.register_client(client("client-2"))
    assert tokens.refresh_token is not None
    assert await provider.load_refresh_token(client("client-2"), tokens.refresh_token) is None
    code, _ = await code_for(provider, container)
    assert await provider.load_authorization_code(client("client-2"), code) is None


async def test_user_can_list_and_revoke_sessions(container: Container) -> None:
    provider = provider_for(container)
    tokens, _, principal = await tokens_for(provider, container)
    identity = await container.identities.resolve(principal)
    sessions = await provider.sessions_for_user(identity.user_id)
    assert [item.client_name for item in sessions] == ["Test"]
    assert sessions[0].expires_at is None
    family = uuid.UUID(sessions[0].family_id)
    await provider.revoke_user_session(uuid.uuid4(), family)
    assert await provider.load_access_token(tokens.access_token) is not None
    await provider.revoke_user_session(identity.user_id, family)
    assert await provider.load_access_token(tokens.access_token) is None


async def test_saved_oracle_sessions_use_the_current_role_mapping(container: Container) -> None:
    principal = login()
    assert (await container.identities.login(principal)).principal.roles == {"oracle-user"}
    container.settings.oracle_role_mappings = ["ADA=oracle-approver"]
    assert (await container.identities.resolve(principal)).principal.roles == {
        "oracle-user",
        "oracle-approver",
    }
    container.settings.oracle_role_mappings = []
    assert (await container.identities.resolve(principal)).principal.roles == {"oracle-user"}


async def test_indefinite_authorization_rotates_after_old_code_cleanup(
    container: Container,
) -> None:
    provider = provider_for(container)
    tokens, code, _ = await tokens_for(provider, container)
    assert tokens.refresh_token is not None
    async with container.sessions.begin() as session:
        await session.execute(
            update(OAuthGrant).values(expires_at=datetime.now(UTC) - timedelta(days=60))
        )
    await cleanup_expired(container.settings, container.sessions)
    refresh = await provider.load_refresh_token(client(), tokens.refresh_token)
    assert refresh is not None and refresh.expires_at is None
    rotated = await provider.exchange_refresh_token(client(), refresh, ["oracle:read"])
    assert await provider.load_access_token(rotated.access_token) is not None
    # The original family still supports revocation on code replay.
    assert await provider.load_authorization_code(client(), code) is None
    assert await provider.load_access_token(rotated.access_token) is None


async def test_thirty_day_authorization_preserves_absolute_refresh_expiry(
    container: Container,
) -> None:
    provider = provider_for(container)
    code, _ = await code_for(provider, container, ttl_seconds=30 * 86_400)
    grant = await provider.load_authorization_code(client(), code)
    assert grant is not None
    tokens = await provider.exchange_authorization_code(client(), grant)
    assert tokens.refresh_token is not None
    refresh = await provider.load_refresh_token(client(), tokens.refresh_token)
    assert refresh is not None and refresh.expires_at is not None
    assert abs(refresh.expires_at - (datetime.now(UTC).timestamp() + 30 * 86_400)) < 5
    rotated = await provider.exchange_refresh_token(client(), refresh, ["oracle:read"])
    assert rotated.refresh_token is not None
    replacement = await provider.load_refresh_token(client(), rotated.refresh_token)
    assert replacement is not None and replacement.expires_at == refresh.expires_at
    async with container.sessions.begin() as session:
        await session.execute(update(OAuthTokenRecord).values(expires_at=datetime.now(UTC)))
    with pytest.raises(TokenError, match="no longer valid"):
        await provider.exchange_refresh_token(client(), replacement, ["oracle:read"])


async def test_signed_in_browser_authorizes_another_client_without_oracle_password(
    container: Container, monkeypatch: pytest.MonkeyPatch
) -> None:
    validate = AsyncMock(return_value=True)
    monkeypatch.setattr("oracle_mcp.presentation.web.auth.validate_login", validate)
    app = create_app(container.settings)
    provider = provider_for(container)
    origin = {"Origin": container.settings.base_url}
    transport = httpx.ASGITransport(app=app)

    def csrf(page: httpx.Response) -> str:
        match = re.search(r'name="csrf" value="([a-f0-9]+)"', page.text)
        assert page.status_code == 200 and match is not None, page.text
        return match.group(1)

    try:
        for registration in [client(), client("client-2")]:
            await provider.register_client(registration)
        async with httpx.AsyncClient(
            transport=transport, base_url=container.settings.base_url
        ) as browser:
            first_client = client()
            url = await provider.authorize(first_client, params())
            page = await browser.get(url)
            transaction = parse_qs(urlparse(url).query)["tx"][0]
            first = await browser.post(
                "/auth/oracle/login",
                headers=origin,
                data={
                    "csrf": csrf(page),
                    "transaction": transaction,
                    "connection_id": "oracle-develop",
                    "username": "ADA",
                    "password": "synthetic",
                },
            )
            assert first.status_code == 303
            assert "oracle_mcp_session" in first.cookies

            next_client = client("client-2")
            next_url = await provider.authorize(next_client, params())
            consent = await browser.get(next_url)
            assert 'name="password"' not in consent.text
            transaction = parse_qs(urlparse(next_url).query)["tx"][0]
            authorized = await browser.post(
                "/auth/oracle/login",
                headers=origin,
                data={"csrf": csrf(consent), "transaction": transaction},
            )
            assert authorized.status_code == 303

        code = parse_qs(urlparse(authorized.headers["location"]).query)["code"][0]
        grant = await provider.load_authorization_code(next_client, code)
        assert grant is not None
        tokens = await provider.exchange_authorization_code(next_client, grant)
        access = await provider.load_access_token(tokens.access_token)
        principal = principal_from_access_token(access, container.settings.auth_provider)
        credential = await container.credentials.resolve(
            principal, container.registry.get("oracle-develop"), CredentialMode.PERSONAL
        )
        assert credential.username == "ADA"
        validate.assert_awaited_once()
    finally:
        await app.state.container.close()


async def test_foreign_resource_is_rejected(container: Container) -> None:
    provider = provider_for(container)
    await provider.register_client(client())
    with pytest.raises(AuthorizeError):
        await provider.authorize(client(), params("https://other.example/mcp"))
