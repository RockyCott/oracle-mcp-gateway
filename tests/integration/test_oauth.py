from __future__ import annotations

import asyncio
import uuid
from urllib.parse import parse_qs, urlparse

import pytest
from mcp.server.auth.provider import AuthorizationParams, AuthorizeError, TokenError
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl

from oracle_mcp.container import Container
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.auth import build_auth_provider, principal_from_access_token
from oracle_mcp.infrastructure.oauth_provider import PostgresOAuthProvider, oracle_login_principal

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


async def code_for(provider: PostgresOAuthProvider, container: Container) -> tuple[str, Principal]:
    await provider.register_client(client())
    url = await provider.authorize(client(), params())
    transaction = parse_qs(urlparse(url).query)["tx"][0]
    principal = login()
    identity = await container.identities.login(principal)
    location = await provider.complete_authorization(transaction, principal, identity.user_id)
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
    family = uuid.UUID(sessions[0].family_id)
    await provider.revoke_user_session(uuid.uuid4(), family)
    assert await provider.load_access_token(tokens.access_token) is not None
    await provider.revoke_user_session(identity.user_id, family)
    assert await provider.load_access_token(tokens.access_token) is None


async def test_foreign_resource_is_rejected(container: Container) -> None:
    provider = provider_for(container)
    await provider.register_client(client())
    with pytest.raises(AuthorizeError):
        await provider.authorize(client(), params("https://other.example/mcp"))
