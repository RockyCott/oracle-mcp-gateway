import json
from typing import Any

import httpx
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

from oracle_mcp.container import Container
from oracle_mcp.domain.identity import AuthenticationProvider
from oracle_mcp.presentation.mcp_server import build_mcp


async def test_connection_capabilities_use_the_same_policy_as_the_tool(
    container: Container,
) -> None:
    container.settings.auth_provider = AuthenticationProvider.KEYCLOAK
    verifier = StaticTokenVerifier(
        {
            f"fixture-{name}": {
                "client_id": "test",
                "azp": "test",
                "scopes": ["oracle:read"],
                "iss": "https://identity.example/realm",
                "sub": name,
                "realm_access": {"roles": [role]},
            }
            for name, role in [("ada", "oracle-developer"), ("reviewer", "oracle-approver")]
        },
        required_scopes=["oracle:read"],
    )
    app = build_mcp(container, verifier).http_app(stateless_http=True, json_response=True)
    async with (
        app.lifespan(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://localhost",
            headers={"Accept": "application/json, text/event-stream"},
        ) as client,
    ):

        async def request(
            method: str, params: dict[str, Any], *, user: str | None = None
        ) -> httpx.Response:
            headers = {"Authorization": f"Bearer fixture-{user}"} if user else {}
            return await client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            )

        uri = "oracle://connections/oracle-develop/capabilities"
        assert (await request("resources/read", {"uri": uri})).status_code == 401
        skill = {"uri": "skill://oracle-schema-exploration/SKILL.md"}
        assert (await request("resources/read", skill)).status_code == 401
        skill_response = await request("resources/read", skill, user="reviewer")
        assert "oracle-schema-exploration" in skill_response.json()["result"]["contents"][0]["text"]
        listing = await request("resources/templates/list", {}, user="reviewer")
        assert {row["uriTemplate"] for row in listing.json()["result"]["resourceTemplates"]} == {
            "oracle://connections/{connection_id}/capabilities"
        }
        allowed = await request("resources/read", {"uri": uri}, user="ada")
        content = allowed.json()["result"]["contents"][0]
        assert content["mimeType"] == "application/json"
        capabilities = json.loads(content["text"])
        tool = await request(
            "tools/call",
            {"name": "get_connection", "arguments": {"connection_id": "oracle-develop"}},
            user="ada",
        )
        assert capabilities == tool.json()["result"]["structuredContent"]
        assert capabilities["connection_id"] == "oracle-develop"
        assert {"host", "port", "dsn", "password"}.isdisjoint(capabilities)
        denied = await request("resources/read", {"uri": uri}, user="reviewer")
        missing = await request(
            "resources/read",
            {"uri": "oracle://connections/unknown-connection/capabilities"},
            user="reviewer",
        )
        assert denied.json()["error"] == missing.json()["error"]
