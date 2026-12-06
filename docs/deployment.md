# Deploy over HTTPS

This recipe uses a VM, Docker Compose, a dedicated HTTPS domain, PostgreSQL
for gateway state, existing Oracle targets, and an external Keycloak realm.
The bundled Keycloak container uses development settings. For a local trial
with synthetic databases, use the [lab](getting-started.md#try-the-synthetic-lab).

## 1. Prepare the VM and sign-in

- Install Docker with Compose and verify `docker info`.
- Point DNS at the reverse proxy, provision a TLS certificate, and verify
  that the gateway container can reach the Oracle listeners and Keycloak.
- Follow [external Keycloak setup](authentication.md#external-keycloak).
  Register separate callbacks for the portal and each MCP client.
- Plan role assignments and use least-privileged Oracle accounts. Configure
  `enabled: false` on targets you want to keep out of service.

## 2. Configure files and secrets

From the repository root, generate the private files if this is a fresh VM.

```bash
python3 scripts/bootstrap_local.py --auth-provider keycloak
```

Set production overrides in `.env` and replace the example origins and hosts.
Keep your real registry and secret directory private.

```dotenv
ORACLE_MCP_ENVIRONMENT=production
ORACLE_MCP_AUTH_PROVIDER=keycloak
ORACLE_MCP_HTTP_PORT=8010
ORACLE_MCP_PUBLIC_BASE_URL=https://oracle-mcp.example.com
ORACLE_MCP_ALLOWED_HOSTS=oracle-mcp.example.com,localhost,127.0.0.1
ORACLE_MCP_ALLOWED_ORIGINS=https://oracle-mcp.example.com
ORACLE_MCP_OIDC_REALM_URL=https://sso.example.com/realms/oracle-mcp
ORACLE_MCP_OIDC_AUDIENCE=oracle-mcp
ORACLE_MCP_OIDC_REQUIRED_SCOPES=openid,oracle:read
ORACLE_MCP_WEB_CLIENT_ID=oracle-mcp-web
ORACLE_MCP_CONNECTIONS_CONFIG_HOST_PATH=./config/connections.local.yaml
ORACLE_MCP_SECRETS_DIR=./secrets
ORACLE_MCP_PROD_SHARED_ENABLED=false
ORACLE_MCP_ENABLE_PRODUCTION_EXECUTION=false
```

1. Edit the registry to fill in each enabled target's Oracle host, port,
   and service name or SID. Use an explicit schema allowlist for production
   entries. The supplied example sets the production registration to
   disabled. [Registry and TLS settings](operations.md#configure-oracle-targets)
2. Put the confidential portal client's Keycloak secret in
   `secrets/web_client_secret`. Keep the generated
   `secrets/web_session_secret`, `secrets/encryption_keys`, and
   `secrets/postgres_password` private and persistent.
3. If using PostgreSQL from Compose, leave `secrets/database_url` pointed
   to `postgres:5432`. For a managed service, write its
   `postgresql+asyncpg://user:password@host:port/database` connection URL
   there, percent-encode reserved password characters, and configure TLS as
   required by your provider. Allow the migration and app containers to
   reach the database.
4. If the public issuer is unreachable from the container, configure a
   secure `ORACLE_MCP_OIDC_INTERNAL_REALM_URL` for server-to-server token
   exchange and JWKS. If only the signing keys have a different URL, set
   `ORACLE_MCP_OIDC_JWKS_URL`.

Compose uses secret files for PostgreSQL, the portal, encryption, and
metrics. Editing a similarly named direct environment variable does not
override the mounted file. Follow [settings precedence](operations.md#configuration-reference)
when making an override.

## 3. Build, migrate, and start

For a proxy on the host and bundled PostgreSQL, use the base Compose stack.

```bash
docker compose config --quiet
docker compose build migrate
docker compose run --rm --no-deps migrate python scripts/validate_config.py
docker compose up -d --wait
docker compose ps -a
curl -fsS http://127.0.0.1:8010/readyz
```

`migrate` applies Alembic and must finish successfully.
`app` serves HTTP on the loopback port published by Compose. The proxy
is the public HTTPS entry point. The application health check uses
`/readyz`, which waits for PostgreSQL and registry synchronization.

If you use **managed PostgreSQL** with the base stack, build and validate
as above and run the steps explicitly without starting the bundled database.

```bash
docker compose run --rm --no-deps migrate
docker compose up -d --no-deps --wait app
```

If you use **a containerized proxy** on a dedicated Docker network, prefer
`compose.prod.yaml`. Create the external `proxy` network once, attach
the proxy to it, and use `app:8000` as the proxy upstream on that network.
The override removes the host port and profiles the migration service.

```bash
docker network create proxy
docker compose -f compose.yaml -f compose.prod.yaml build migrate
# Start the following service only when using bundled PostgreSQL.
docker compose -f compose.yaml -f compose.prod.yaml up -d --wait postgres
docker compose -f compose.yaml -f compose.prod.yaml run --rm --no-deps migrate
docker compose -f compose.yaml -f compose.prod.yaml up -d --no-deps --wait app
```

Use a single app worker with this release. The process manages its own
Oracle pools, request limits, and transport sessions for legacy clients.

## 4. Configure the proxy and verify

For a host Nginx proxy, adapt this example. Substitute real certificate
paths and allow inbound HTTPS to your proxy.

```nginx
server {
    listen 443 ssl;
    server_name oracle-mcp.example.com;
    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;
    access_log off;

    location / {
        proxy_pass http://127.0.0.1:8010;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
        proxy_read_timeout 120s;
    }

    location = /metrics {
        return 404;
    }
}
```

Run `nginx -t` and reload Nginx. Forward all app routes, including
`/mcp`, `/.well-known/`, `/auth/`, `/portal/`, and static assets.
Forward the MCP client authorization and protocol headers. Keep OAuth
codes and links with credentials out of proxy access logs. Set
`ORACLE_MCP_TRUSTED_PROXY_IPS` to the exact proxy IP observed by Uvicorn
if using forwarded IPs. Add a browser-client origin only when it sends
that exact origin.

```bash
curl -fsS https://oracle-mcp.example.com/healthz
curl -fsS https://oracle-mcp.example.com/readyz
curl -fsS https://oracle-mcp.example.com/.well-known/oauth-protected-resource/mcp
```

Check that the resource URL is `https://oracle-mcp.example.com/mcp`
and the advertised authorization server is your realm. Open
`https://oracle-mcp.example.com/portal`, link an authorized account,
and test an MCP client from the network it will actually use. Confirm a
bounded read, role assignments, and user isolation with a second user.
[Onboarding checklist](authentication.md#onboard-and-offboard-users)

## Upgrade and recover

1. Record the image tag and Alembic revision. Back up PostgreSQL and keep
   the key ring separately. Use `pg_dump -Fc` against the application
   database, or your provider's backup and tested restore process.
2. Set `ORACLE_MCP_IMAGE_TAG` to a new release-specific tag and run
   `docker compose build migrate`. You can also build and publish
   `oracle-mcp-gateway` to your registry in CI, then override the
   `image` of **both** `app` and `migrate` to use the same digest.
3. In the deployment maintenance window, run migrations and start the new
   image using the appropriate commands above. Verify readiness, OAuth,
   portal sign-in, and a read on an authorized target.
4. For rollback, check the previous release's schema requirements and
   restore a compatible backup and its key ring when necessary. Changing
   an Oracle hostname, service, or TLS descriptor can require users to
   validate or link credentials again.

Run a restore exercise on a disposable database before relying on a backup.
[Key rotation and maintenance](operations.md#maintenance)
