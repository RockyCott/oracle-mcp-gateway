# Authentication and users

Set `ORACLE_MCP_AUTH_PROVIDER` once per gateway, then recreate the
application after a change. Keep separate deployments when you need
different modes at the same time.

| Mode | How a client signs in | Which Oracle credentials it uses |
| --- | --- | --- |
| `local` | A separate MCP bearer token, over loopback | One operator-configured Oracle account on one explicit target. Metadata and reads only. |
| `oracle` | Browser sign-in with an eligible Oracle account. The gateway issues OAuth tokens. | A session-bound credential for the target used at sign-in. Browser linking can manage other authorized targets. |
| `keycloak` | An individual Keycloak OAuth login | The Oracle account the user links on each authorized target, or an explicitly enabled shared read-only account where policy permits. |

The gateway checks the authenticated identity, scopes, roles, and target
policy. The Oracle user still needs the database grants for an operation.
The personal bearer, an OAuth access token, and the Oracle password have
different purposes. Enter the Oracle credential only in local settings
or the gateway's browser form.

## Personal mode

Follow the [personal setup](getting-started.md#personal-mode-with-your-oracle-account).
Keep it on the same computer. The token represents the one account
configured for the gateway. To give users individual logins on your local
machine or network, use Oracle-backed OAuth or Keycloak.

## Oracle-backed OAuth

Use this for local multi-user development when each person has an Oracle
login and you can use a registered development database as the login
authority.

1. Generate the state and secrets with
   `python3 scripts/bootstrap_local.py --auth-provider oracle`.
   Edit `config/connections.local.yaml` using the
   [target guide](getting-started.md#register-your-oracle-database).
   Set `authentication_enabled: true` on the enabled development target
   you trust to validate sign-ins. Production targets cannot be login
   authorities.
2. Set these variables in `.env`. Replace role-mapping entries with your
   users and roles, or omit them if everyone only needs the default role.

   ```dotenv
   ORACLE_MCP_AUTH_PROVIDER=oracle
   ORACLE_MCP_ORACLE_AUTH_CONNECTION_IDS=oracle-develop
   ORACLE_MCP_ORACLE_ROLE_MAPPINGS='APP_DEVELOPER=oracle-developer,APP_REVIEWER=oracle-approver'
   ORACLE_MCP_PROD_SHARED_ENABLED=false
   ORACLE_MCP_ENABLE_PRODUCTION_EXECUTION=false
   ```

   A successful login receives the baseline `oracle-user` role. Explicit
   role mappings can add privileges. Mappings use Oracle usernames across
   the configured login targets. Prefer one trusted login authority if
   independently administered databases could have the same username.
   Grant administrative access deliberately with
   `ORACLE_MCP_ORACLE_ADMIN_USERNAMES` or an explicit role mapping.

3. Start and verify the app.

   ```bash
   docker compose build migrate
   docker compose up -d --wait
   curl -fsS http://localhost:8010/readyz
   curl -fsS http://localhost:8010/.well-known/oauth-authorization-server
   ```

4. Open [the portal](http://localhost:8010/portal), select the login target,
   and enter your own Oracle username and password. For the MCP client,
   add `http://localhost:8010/mcp` with OAuth. The bundled client uses
   dynamic registration for this mode.

   ```bash
   uv run --frozen python scripts/mcp_client.py --dynamic-registration login
   uv run --frozen python scripts/mcp_client.py --dynamic-registration identity
   uv run --frozen python scripts/mcp_client.py --dynamic-registration connections
   ```

   Use the client install step in [getting started](getting-started.md).
   Complete the browser prompt with the target and Oracle account you
   intend to use. The gateway verifies the login before issuing a token
   and associates the verified credential with this OAuth session.

5. Test with a second Oracle user in a separate client session and browser
   profile. For the bundled client, set a distinct
   `ORACLE_MCP_CLIENT_STATE_DIR` for each user or environment. Compare
   identity, permitted connections, and a small query on the intended schema.

## Local Keycloak

[Start the synthetic lab](getting-started.md#try-the-synthetic-lab)
to exercise the login flow without real data. For your own Oracle target,
use the regular registry and start the Keycloak stack and app without
the synthetic overlay, using the commands below.

```bash
python3 scripts/bootstrap_local.py --auth-provider keycloak
docker compose --env-file infra/keycloak/.env -f infra/keycloak/compose.yaml up -d --wait
docker compose -f compose.yaml -f compose.keycloak.yaml build migrate
docker compose -f compose.yaml -f compose.keycloak.yaml up -d --wait
curl -fsS http://localhost:8010/readyz
```

Set `ORACLE_MCP_AUTH_PROVIDER=keycloak` in an existing `.env`. Use
[the local Keycloak console](http://localhost:8080/admin/) with `admin`
and the generated `KEYCLOAK_ADMIN_PASSWORD`. This is the identity
provider's console. Use the gateway's
[My Oracle accounts page](http://localhost:8010/portal/accounts) to link
database credentials and the [portal](http://localhost:8010/portal) to
manage app access. Demo identities inherit the generated
`LOCAL_USER_PASSWORD`. The realm imports when first created. On
subsequent runs, manage it in the console.
[Local Keycloak stack](../infra/keycloak/README.md)

## External Keycloak

1. Create or select a realm. Copy its exact public `issuer` from
   `<realm>/.well-known/openid-configuration` into
   `ORACLE_MCP_OIDC_REALM_URL`. Use an HTTPS issuer in production.
   The gateway can fetch keys and exchange portal codes using a reachable
   backchannel URL. Token issuer validation still uses the public URL.
2. For each MCP client, register Authorization Code flow with PKCE S256
   and the exact redirect URI shown by that client. The bundled static
   example uses a public client named `oracle-mcp`. Configure a Keycloak
   audience mapper to put `ORACLE_MCP_OIDC_AUDIENCE` (default
   `oracle-mcp`) in the **access token**. Advertise `openid` and include
   `oracle:read` in token scopes. Make `oracle:change` available only as
   needed. Include a subject, authorized party (`azp`), and
   `realm_access.roles` in the access token.
3. Create the separate, confidential **portal** client. Enable
   Authorization Code with PKCE S256 and register
   `https://your-mcp-host.example.com/auth/callback` and the permitted
   post-logout redirect back to the public origin. Include
   `realm_access.roles` in the access token for the portal client too.
   Set `ORACLE_MCP_WEB_CLIENT_ID` to its ID and write its secret to the
   Compose-mounted file `secrets/web_client_secret`.
4. Define application roles, grant them to users or groups, then test
   browser and MCP sign-in independently. The OAuth redirect for a
   desktop or hosted MCP client is the callback provided by that client,
   while the portal uses `/auth/callback` at the gateway origin.

The [demo realm](../infra/keycloak/realm-export.json) shows the mappers
and role names. Use its settings as a reference when creating your
secured realm. [Keycloak server administration](https://www.keycloak.org/docs/26.6.4/server_admin/)

### Common roles

| Role | Typical use |
| --- | --- |
| `oracle-user` | Discover and read enabled development and production targets, subject to their policy and credentials. |
| `oracle-developer` | Read and request or execute changes in development where allowed. Read authorized production targets. |
| `oracle-production-user` | Use production targets and the production change workflow where policy allows. The deployed production gateway disables execution. |
| `oracle-approver` | Review production changes from the browser. Assign a separate read role if this person needs data access. |
| `oracle-auditor` | Review audit events in the browser. |
| `oracle-administrator` | Manage application users and access in the portal. Assign a data role separately if needed. |

## Onboard and offboard users

1. Create or enable an individual identity and grant the intended role.
   Ensure their Oracle account has the corresponding schema grants.
2. The user opens `<PUBLIC_BASE_URL>/portal/accounts` and signs in.
   In Keycloak mode, choose the intended connection and **Link account**.
   Enter the Oracle username and password in the form. Use session-only
   persistence where offered if you want the credential to expire with
   the session. For a tool response with `status: action_required`, open
   the exact `action.url` returned to the caller.
3. The user signs in from their MCP client and calls
   `get_current_identity`, `list_connections`, and `list_my_accounts`.
   Verify a bounded read. Repeat with two users whose database access
   differs before inviting everyone.
4. For offboarding, remove upstream role assignments as appropriate and
   revoke sessions and linked credentials. Users can manage their own
   accounts at `/portal/accounts` and sessions at `/portal/sessions`.
   Administrators use `/portal/admin` to disable access or revoke an
   application's user state, and the identity provider for issued
   Keycloak sessions. Remove database grants or disable the underlying
   Oracle account according to your organization's policy.

See [portal routes and operations](operations.md#portal-pages) and
[client configuration](clients.md) for the endpoint and callback formats.
