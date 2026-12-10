# Configuration and operations

## Portal pages

Open the gateway's public base URL, then **Open the portal**. With the default
local port, the dashboard is [http://localhost:8010/portal](http://localhost:8010/portal).
In a team deployment, use the HTTPS origin instead. The portal signs in
with the local access key, Oracle credentials, or Keycloak, depending
on the server mode.

| Page | Use it to |
| --- | --- |
| `/portal` | See your connections, linked accounts, recent requests, and recent client use. |
| `/portal/connections` | Inspect registered targets and limits, and run a TCP reachability check on a visible target. |
| `/portal/accounts` | Link, reauthenticate, revoke, or remove your Oracle account for an authorized target. |
| `/portal/sessions` | Review browser sessions and observed MCP client access. Revoke supported sessions or use the Keycloak account link for Keycloak sign-ins. |
| `/portal/requests` | Review your change requests and their status. |
| `/portal/approvals` | Review pending changes if your role allows it. |
| `/portal/admin` | Manage gateway users and roles or revoke user access as an administrator. |
| `/portal/audit` | Filter audit events with an audit role. |

To change a target's hostname, listener port, service, schema policy,
or limits, edit the registry and restart `app`. The connections page
reports the active registry. To change the Keycloak user or OAuth
registration, use your realm's administration console.

## Configure Oracle targets

The bootstrap script copies [the example registry](../config/connections.example.yaml)
to `config/connections.local.yaml`. In Compose, set
`ORACLE_MCP_CONNECTIONS_CONFIG_HOST_PATH` to the local file to mount.
When running Python directly, set `ORACLE_MCP_CONNECTIONS_CONFIG_PATH`.
Keep private descriptors in untracked files. The YAML has no password fields.

| Setting in a target | Example and use |
| --- | --- |
| `id` | `oracle-develop`. The stable ID clients pass explicitly. Keep it stable for existing account links. |
| `environment` | `develop` or `production`. Determines gateway role checks. |
| `host`, `port` | `oracle-dev.example.com`, `1521`. The Oracle listener as seen from the container. |
| `service_name` or `sid` | Choose exactly one, as provided by the DBA. For a pluggable database, use its service name. |
| `enabled`, `authentication_enabled` | Only enabled targets are available. A trusted development target can be an Oracle login authority. |
| `driver_mode`, `tls` | The stock image uses the Thin driver. Set `tls: true` for TCPS. |
| `allowed_schemas`, `restricted_objects` | Schema allowlist and optional object restrictions. Use explicit allowed schemas in production. |
| `allowed_operations` | Select from `metadata`, `read`, and `change_request`. Default to the minimum categories needed. |
| `credential_strategy` | `personal` or `personal_or_shared_readonly`. Shared mode also needs deployment-level enablement and a read-only account. |
| `approval_required` | Must be true for a production target. |
| `query_timeout_seconds`, `connection_timeout_seconds`, `max_rows`, `max_response_bytes`, `max_concurrency` | Per-target bounds for connection and query work. |

The base Compose example reserves `oracle-develop` and `oracle-production`
IDs for team-mode config validation. Keep the unused production entry
disabled. Additional targets can have their own IDs and policies.
Changing a physical descriptor can quarantine stored credentials. Check
**My Oracle accounts** after changing a target.

### Query limits

New configurations allow **5,000 rows per SQL query** by default. Each
target has a `max_rows` setting. The gateway uses the smallest of the
target's value, `ORACLE_MCP_MAX_QUERY_ROWS` (also 5,000 by default),
and a smaller `max_rows` provided by the caller. The supported maximum
is 10,000 rows. The target and global `max_response_bytes` limits can
stop a wide query sooner.

To increase a target to 8,000 rows, set `max_rows: 8000` in that YAML
entry and `ORACLE_MCP_MAX_QUERY_ROWS=8000` or higher in `.env`. Run
`docker compose up -d --wait` to apply the environment setting. For a
YAML-only change, run `docker compose restart app`. Check the effective
value in **Databases** in the portal or call `get_connection`.

Existing registry files keep their explicit caps. For a large result,
use a stable sort order and fetch it in smaller pages. [Query examples](usage.md#run-a-bounded-read)

### Oracle network and TLS

Verify the listener is reachable from the actual app network. If the
database listener is on your Docker host, use `host.docker.internal` on
Docker Desktop. With Docker Engine on Linux, use the override below if needed.

```yaml
services:
  app:
    extra_hosts:
      - "host.docker.internal:host-gateway"
```

For a TLS listener, set `tls: true` and its TCPS port. Use
`ssl_server_cert_dn` when your DBA requires a specific server certificate
DN. If using an Oracle wallet, mount the wallet read-only in the gateway
and set `wallet_location` to the **container path**. Request the appropriate
wallet and client configuration from the DBA. Wallet files and certificate
trust material are deployment inputs. Thick mode needs an Oracle Client
installation, a process-level `ORACLE_MCP_ORACLE_DRIVER_MODE=thick` setting,
and the client libraries available to the process. The stock Compose
image uses Thin mode. [python-oracledb connection handling](https://python-oracledb.readthedocs.io/en/latest/user_guide/connection_handling.html)

## Configuration reference

Host Python reads `.env`, and exported variables take precedence. Docker
Compose uses `.env` for interpolation and injects the settings it explicitly
lists. A configured `*_FILE` takes precedence over the corresponding
direct value. Bootstrap creates files with secrets in a private directory.

| Where | Value |
| --- | --- |
| `.env` | `ORACLE_MCP_AUTH_PROVIDER`, `ORACLE_MCP_ENVIRONMENT`, `ORACLE_MCP_HTTP_PORT`, `ORACLE_MCP_PUBLIC_BASE_URL`, allowed hosts, origins, proxy IPs, and OIDC settings. |
| `.env` for personal mode | `ORACLE_MCP_LOCAL_MCP_TOKEN` is the browser access key and MCP bearer. Set `ORACLE_MCP_LOCAL_CONNECTION_ID` only to limit the gateway to one target. |
| `.env` for direct Oracle OAuth | `ORACLE_MCP_ORACLE_AUTH_CONNECTION_IDS`, `ORACLE_MCP_ORACLE_ROLE_MAPPINGS`, and optional `ORACLE_MCP_ORACLE_ADMIN_USERNAMES`. |
| `.env` for query limits | `ORACLE_MCP_MAX_QUERY_ROWS` and `ORACLE_MCP_MAX_RESPONSE_BYTES` cap individual reads. |
| `.env` for sign-in duration | `ORACLE_MCP_PERSISTENT_CREDENTIAL_TTL` defaults to 2,592,000 seconds for the 30-day option. `ORACLE_MCP_WEB_SESSION_TTL`, `ORACLE_MCP_WEB_SESSION_IDLE_TTL`, and `ORACLE_MCP_OAUTH_REFRESH_TOKEN_TTL` can cap sessions. |
| `secrets/database_url`, `secrets/postgres_password` | Gateway PostgreSQL URL using `postgresql+asyncpg` and password for the bundled PostgreSQL. Oracle listener addresses go in the registry. |
| `secrets/encryption_keys` | Versioned Fernet key ring, such as `current:<key>,previous:<key>`. Keep old keys needed for retained records. |
| `secrets/web_session_secret`, `secrets/web_client_secret` | The portal's signing secret and its confidential Keycloak client's secret. |
| `secrets/prod_shared_username`, `secrets/prod_shared_password` | Optional shared Oracle read-only credentials. Leave these empty and `ORACLE_MCP_PROD_SHARED_ENABLED=false` unless you intend to enable this policy. |
| `secrets/metrics_token` | Optional bearer for the operator-only `/metrics` endpoint. |
| `infra/keycloak/.env` | Local Keycloak admin, demo user, and identity database secrets. |
| `ORACLE_MCP_CLIENT_STATE_DIR` | Optional host-only location for the bundled OAuth client's local state. Use a different directory for each user or test realm. |

The sample [.env.example](../.env.example) lists direct settings. The
[settings source](../src/oracle_mcp/config/settings.py) lists limits and TTLs.
When using Compose, pass settings absent from the base service environment
through a deliberate override. Never share unredacted `docker compose config`
output. Use `docker compose config --quiet` for a syntax check.

To use the new browser setup on an older personal installation, remove
`ORACLE_MCP_LOCAL_USERNAME` and `ORACLE_MCP_LOCAL_PASSWORD` from `.env`.
Keep the generated key. Remove `ORACLE_MCP_LOCAL_CONNECTION_ID` if you
want to show every enabled database. Rebuild, start Compose, then add
your accounts in the portal. Existing browser or OAuth sessions and
Oracle account links with an expiry keep it. Choose **Until you remove
access** the next time you authorize or save an account.

To revoke a local access key, generate a new value with
`python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`, replace
the value of `ORACLE_MCP_LOCAL_MCP_TOKEN` in `.env`, and run
`docker compose up -d --wait`. Sign in to the portal and update the MCP
client with the new key. The gateway keeps your saved Oracle accounts.

To validate the deployed file mounts without connecting to external services,
run the command below after building the migration image.

```bash
docker compose run --rm --no-deps migrate python scripts/validate_config.py
```

## Run Python on the host

Use this for development or IDE debugging. Provide a PostgreSQL database
reachable from the host and stop the Compose app first if it occupies
your chosen port. Run from the repository root.

```bash
uv sync --frozen --all-groups
export ORACLE_MCP_CONNECTIONS_CONFIG_PATH=config/connections.local.yaml
export ORACLE_MCP_DATABASE_URL='postgresql+asyncpg://user:URL_PASSWORD@127.0.0.1:5432/oracle_mcp'
export ORACLE_MCP_ENCRYPTION_KEYS_FILE="$PWD/secrets/encryption_keys"
export ORACLE_MCP_WEB_SESSION_SECRET_FILE="$PWD/secrets/web_session_secret"
export ORACLE_MCP_WEB_CLIENT_SECRET_FILE="$PWD/secrets/web_client_secret"
uv run --frozen python scripts/validate_config.py
uv run --frozen alembic upgrade head
uv run --frozen uvicorn oracle_mcp.main:app --host 127.0.0.1 --port 8010 --reload
```

Replace the PostgreSQL URL and configure `.env` for your chosen mode and
public URL. The files under `secrets/` come from bootstrap.
For host Python, use a registry and Oracle addresses reachable from the host.
Keycloak hosted locally can use its public local issuer directly.

## Maintenance

- Use `/healthz` to see that the app responds and `/readyz` to check gateway
  PostgreSQL and registry sync. Run a query on an approved target to verify
  Oracle credentials and grants.
- Use the correlation ID in structured results, response headers, and logs to
  investigate a request. Audit events in PostgreSQL are separate from logs
  and `/metrics`. Scrape metrics only from a trusted network with the
  configured bearer. Review filter and retention requirements before sharing
  audit data.
- Run Alembic before using a new image and protect database backups along
  with their encryption key history. For key rotation review
  [the rotation command](../scripts/rotate_encryption_keys.py). Verify a new
  key is active before retiring keys used by retained tokens and credentials.
- Changes that need approval use the [browser workflow](usage.md#review-a-change).
  For an unknown execution outcome, verify Oracle and reconcile in the portal
  before attempting a replacement operation.
