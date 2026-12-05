# Authentication and deployment

Set `ORACLE_MCP_AUTH_PROVIDER` to `keycloak`, `oracle`, or `local`. Every
mode uses the same target registry, authorization checks and audit database.

## External Keycloak

Set `ORACLE_MCP_PUBLIC_BASE_URL` to the reachable MCP origin and
`ORACLE_MCP_OIDC_REALM_URL` to the exact issuer. Set `ORACLE_MCP_OIDC_AUDIENCE`
to the audience issued for this MCP. A different internal realm or JWKS URL can
be configured for backchannel access.

Register a client for the MCP application with authorization code and PKCE S256.
Allow its exact callback, and include `openid` and `oracle:read` in access
tokens. Role claims are read from `realm_access.roles`. The browser portal
uses its own confidential client with the callback
`<PUBLIC_BASE_URL>/auth/callback`. Provide its ID and secret through
`ORACLE_MCP_WEB_CLIENT_ID` and `ORACLE_MCP_WEB_CLIENT_SECRET`.

Use the base Compose file for an external provider, or add
`compose.keycloak.yaml` for the local provider. See [local Keycloak](../infra/keycloak/README.md).

## Oracle-backed OAuth

Put `ORACLE_MCP_AUTH_PROVIDER=oracle` in `.env` and set
`ORACLE_MCP_ORACLE_AUTH_CONNECTION_IDS` to registered, enabled destinations
with `authentication_enabled: true`. Set the role mapping explicitly with
`ORACLE_MCP_ORACLE_ROLE_MAPPINGS`; a successful Oracle login alone does not
grant a role. The service validates the browser login against Oracle and
issues its own OAuth access and refresh tokens. Start the base Compose file,
omitting the Keycloak overlay.

```bash
docker compose up -d --build --wait
uv run python scripts/mcp_client.py --dynamic-registration login
```

## Personal instance

Use a separate loopback port and Docker project when a shared deployment
already exists. After running the bootstrap script, place a local override
in `.env.personal` and restrict file permissions to its owner.

```dotenv
ORACLE_MCP_AUTH_PROVIDER=local
ORACLE_MCP_ENVIRONMENT=development
ORACLE_MCP_HTTP_PORT=18010
ORACLE_MCP_PUBLIC_BASE_URL=http://localhost:18010
ORACLE_MCP_ALLOWED_HOSTS=localhost,127.0.0.1
ORACLE_MCP_ALLOWED_ORIGINS=http://localhost:18010
ORACLE_MCP_LOCAL_CONNECTION_ID=oracle-develop
ORACLE_MCP_LOCAL_USERNAME=
ORACLE_MCP_LOCAL_PASSWORD=
ORACLE_MCP_LOCAL_MCP_TOKEN=
ORACLE_MCP_PROD_SHARED_ENABLED=false
ORACLE_MCP_ENABLE_PRODUCTION_EXECUTION=false
```

Generate the MCP bearer with `uv run python -c 'import secrets; print(secrets.token_urlsafe(32))'`.
Supply the username and password of the selected Oracle target only to the
server. A client that accepts custom request headers uses
`Authorization: Bearer <LOCAL_MCP_TOKEN>` with `http://localhost:18010/mcp`.

```bash
docker compose -p oracle-personal --env-file .env --env-file .env.personal \
  up -d --build --wait
curl -fsS http://localhost:18010/readyz
```

Personal mode supports SQL reads and metadata for one target. Reads still
pass through the policy and audit services.

## Remote clients

For a hosted OAuth client, publish the MCP endpoint and authorization
metadata over HTTPS. Configure the publicly advertised issuer and resource
URLs, and register the exact callback URL displayed by that client.
Use a separate OAuth client for each application when client-level attribution
matters. A public OAuth client uses PKCE without a client secret. Enter a client
secret only for a confidential OAuth client.

The personal instance uses an HTTP bearer header, while the remote browser
sign-in modes use OAuth discovery and authorization-code exchange.

| Client | Connection |
| --- | --- |
| ChatGPT on the web | Add a custom MCP server using its HTTPS URL. For a predefined OIDC client, enter its client ID and secret if issued. Register the exact callback displayed by ChatGPT. [OAuth documentation](https://developers.openai.com/plugins/build/auth) |
| Claude on the web or Desktop | Add a remote connector. For a predefined OAuth client, allow `https://claude.ai/api/mcp/auth_callback`. [Connector documentation](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) |
| Claude Code | Register the HTTP URL with `claude mcp add --transport http oracle <URL>`. Use `/mcp` for browser sign-in, or set an Authorization header from the environment in `.mcp.json` for personal mode. [MCP configuration](https://code.claude.com/docs/en/mcp) |
| OpenCode | Add a remote MCP server. Use OAuth discovery or configure the bearer header for a personal loopback instance. [MCP configuration](https://opencode.ai/docs/mcp-servers/) |
| Gemini CLI | Add the HTTP endpoint using `httpUrl` and use OAuth or an Authorization header. [Gemini CLI MCP settings](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md) |
