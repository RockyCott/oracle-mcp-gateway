import re
from secrets import token_urlsafe
from unittest.mock import AsyncMock

import httpx
import pytest
from pydantic import SecretStr

from oracle_mcp.container import Container
from oracle_mcp.domain.credentials import CredentialMode
from oracle_mcp.domain.identity import AuthenticationProvider
from oracle_mcp.infrastructure.auth import LocalTokenVerifier, principal_from_access_token
from oracle_mcp.main import create_app


async def test_local_portal_links_two_targets_for_the_same_bearer(
    container: Container, monkeypatch: pytest.MonkeyPatch
) -> None:
    validate = AsyncMock(return_value=True)
    monkeypatch.setattr("oracle_mcp.application.account_service.validate_login", validate)
    key = token_urlsafe()
    settings = container.settings.model_copy(
        update={
            "auth_provider": AuthenticationProvider.LOCAL,
            "local_mcp_token": SecretStr(key),
        }
    )
    first_app = create_app(settings)
    origin = {"Origin": settings.base_url}
    names = {"oracle-develop": "DEV_READER", "oracle-production": "PROD_READER"}
    accounts_path = "/portal/accounts"

    def csrf(page: httpx.Response) -> str:
        match = re.search(r'name="csrf" value="([a-f0-9]+)"', page.text)
        assert page.status_code == 200 and match is not None, page.text
        return match.group(1)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=first_app), base_url=settings.base_url
    ) as browser:
        initial = await browser.get(accounts_path, follow_redirects=True)
        assert "Sign in to your local gateway" in initial.text
        form = {"csrf": csrf(initial), "access_key": key, "next": accounts_path}
        bad_origin = await browser.post("/auth/login", data=form)
        assert bad_origin.status_code == 403
        signed_in = await browser.post("/auth/login", headers=origin, data=form)
        assert signed_in.status_code == 303
        for connection_id, username in names.items():
            path = f"{accounts_path}/{connection_id}/link"
            page = await browser.get(path)
            assert "Until you remove access" in page.text
            response = await browser.post(
                path,
                headers=origin,
                data={"csrf": csrf(page), "username": username, "password": "synthetic"},
            )
            assert response.status_code == 303, response.text
        saved_cookie = browser.cookies["oracle_mcp_session"]
    await first_app.state.container.close()

    restarted = create_app(settings)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=restarted),
            base_url=settings.base_url,
            cookies={"oracle_mcp_session": saved_cookie},
        ) as browser:
            accounts = await browser.get(accounts_path)
            assert accounts.status_code == 200
            assert all(name in accounts.text for name in names.values())

        new_container: Container = restarted.state.container
        verifier = LocalTokenVerifier(settings)
        for _ in range(2):
            access = await verifier.verify_token(key)
            principal = principal_from_access_token(access, settings.auth_provider)
            for connection_id, username in names.items():
                target = new_container.registry.get(connection_id)
                credential = await new_container.credentials.resolve(
                    principal, target, CredentialMode.AUTO
                )
                assert credential.username == username
                assert not new_container.credentials.shared_available(target)
        assert validate.await_count == 2
    finally:
        await restarted.state.container.close()

    rotated = SecretStr(token_urlsafe())
    rotated_app = create_app(settings.model_copy(update={"local_mcp_token": rotated}))
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=rotated_app),
            base_url=settings.base_url,
            cookies={"oracle_mcp_session": saved_cookie},
        ) as browser:
            assert (await browser.get(accounts_path)).status_code == 303
    finally:
        await rotated_app.state.container.close()
