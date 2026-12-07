# Getting started

Run commands from the repository root in Bash or Zsh. On Windows, use
Docker Desktop with WSL and run the commands from your Linux shell.

## 1. Install and check prerequisites

Install Git, Docker Engine or Docker Desktop with the Compose plugin,
Python 3.12, and curl. You need [uv](https://docs.astral.sh/uv/)
only to run the client or Python development commands on your host.

```bash
git --version
docker info --format '{{.ServerVersion}}'
docker compose version
python3 --version
curl --version
```

The Docker command should print a server version. Start Docker if it
reports that the engine is unreachable. Port 8010 must be available.
For a new installation, pass `--port 18010` to bootstrap if you want to
use 18010 instead. Use the same port in your browser and client URLs.
[Install Docker Compose](https://docs.docker.com/compose/install/)

## Personal mode with your Oracle account

### 2. Generate local settings

Clone and enter the checkout if you have not already done so.

```bash
git clone https://github.com/RockyCott/oracle-mcp-gateway.git
cd oracle-mcp-gateway
python3 scripts/bootstrap_local.py --auth-provider local
```

Bootstrap writes `.env`, `secrets/`, and `config/connections.local.yaml`.
It also prepares a private configuration file for the optional Keycloak
lab. Existing files and keys are preserved. The gateway uses the generated
PostgreSQL password and encryption key when it starts.

In `.env`, edit these settings. Replace the username and password with
the account on the Oracle target you want to read.

```dotenv
ORACLE_MCP_AUTH_PROVIDER=local
ORACLE_MCP_LOCAL_CONNECTION_ID=oracle-develop
ORACLE_MCP_LOCAL_USERNAME=APP_READER
ORACLE_MCP_LOCAL_PASSWORD='replace-with-your-oracle-password'
```

Keep the generated `ORACLE_MCP_LOCAL_MCP_TOKEN`. If bootstrap kept an old
`.env` with no token, add a fresh value from
`python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`.
Use single quotes in `.env` for a literal password containing spaces,
`#`, or `$` when its contents permit it. Keep the file private.

### Register your Oracle database

Ask your DBA for the listener hostname, port, service name or SID, and
schemas your account may read. For example, edit the first entry of
`config/connections.local.yaml` as follows. Replace values and keep
the disabled production entry if you plan to use a team mode later.

```yaml
connections:
  - id: oracle-develop
    display_name: Oracle Development
    environment: develop
    host: oracle-dev.example.com
    port: 1521
    service_name: appdev.example.com
    driver_mode: thin
    credential_strategy: personal
    enabled: true
    authentication_enabled: false
    allowed_schemas: [APP_DATA]
    allowed_operations: [metadata, read]
```

- The `id` is a stable name for the MCP client. It must match
  `ORACLE_MCP_LOCAL_CONNECTION_ID`. The `host` is the Oracle listener's
  hostname or IP, without a URL scheme. Set exactly one of
  `service_name` or `sid`.
- Keep credentials in `.env` for personal mode, or enter them in the
  browser in team modes. The registry holds database descriptors and policy.
- Oracle must be reachable from the **container**. Inside it,
  `localhost` is the gateway container. For Oracle running on the Docker
  host, Docker Desktop provides `host.docker.internal`. On Docker Engine
  on Linux, you can map that hostname to `host-gateway` for `app` using
  a Compose override. The listener must accept traffic from that network.
- For TCPS, set `tls: true` and follow the
  [network and TLS guide](operations.md#oracle-network-and-tls).

### 3. Start the containers

```bash
docker compose config --quiet
docker compose build migrate
docker compose up -d --wait
docker compose ps -a
curl -fsS http://localhost:8010/readyz
```

You should see `postgres` and `app` running and healthy, and `migrate`
exited with code 0. The response should include `"status":"ready"`
and one registered connection. To check the mounted configuration when
troubleshooting, use the validation command below.

```bash
docker compose run --rm --no-deps migrate python scripts/validate_config.py
```

A successful validation checks settings and YAML. The next step tests
the external Oracle account and grants.

### Verify the MCP and the Oracle login

Add `http://localhost:8010/mcp` as a **Streamable HTTP** server and use
`Authorization: Bearer <personal MCP token>`. Run `list_connections`
and check that it contains your chosen ID. Use that ID for the first query.

```json
{
  "connection_id": "oracle-develop",
  "sql": "SELECT 1 AS HEALTH_CHECK FROM DUAL"
}
```

Use those arguments with `execute_query`. A successful result includes
`"status":"success"` and `"rows":[["1"]]`. If the target appears but the
query fails, use [Oracle connection diagnostics](troubleshooting.md).

To try the same flow from the host, install [uv](https://docs.astral.sh/uv/)
and enter the generated MCP token at the hidden prompt. Edit the target ID
in the command if you chose a different one.

```bash
uv sync --frozen
printf 'Personal MCP token: '
IFS= read -rs ORACLE_MCP_ACCESS_TOKEN
printf '\n'
export ORACLE_MCP_ACCESS_TOKEN
uv run --frozen python scripts/mcp_client.py --bearer connections
uv run --frozen python scripts/mcp_client.py --bearer query \
  --connection oracle-develop --sql 'SELECT 1 AS HEALTH_CHECK FROM DUAL'
unset ORACLE_MCP_ACCESS_TOKEN
```

In personal mode, manage the account and target by editing `.env` and the
registry and rerunning `docker compose up -d --wait`. The browser
account and admin portal requires an interactive sign-in mode. To stop the
stack and keep PostgreSQL data and credentials, run `docker compose down`.

## Try the synthetic lab

Start from a separate, fresh checkout so its generated settings, credentials,
and test Compose projects stay separate from your own Oracle targets. The
two disposable Oracle Free instances contain synthetic data only. The lab
downloads database images and the first boot can take several minutes.

```bash
python3 scripts/bootstrap_local.py --auth-provider keycloak
docker compose --env-file infra/keycloak/.env -f infra/keycloak/compose.yaml up -d --wait

E2E_ENCRYPTION_KEYS=unused docker compose --env-file infra/keycloak/.env \
  -f infra/testing/compose.yaml up -d --wait oracle-develop oracle-production

docker compose -f compose.yaml -f compose.keycloak.yaml -f compose.synthetic.yaml build migrate
docker compose -f compose.yaml -f compose.keycloak.yaml -f compose.synthetic.yaml up -d --wait
sh scripts/smoke-test.sh http://localhost:8010
```

The smoke test prints health, readiness, and OAuth metadata. The lab
expects two registered Oracle targets. Open
[My Oracle accounts](http://localhost:8010/portal/accounts)
and sign in with `local-developer` using `LOCAL_USER_PASSWORD` from
`infra/keycloak/.env`. Link `oracle-develop` to the synthetic Oracle
user `ADA` with password `Synthetic_ada_1`. Keep production execution
disabled in the gateway settings.

```bash
uv sync --frozen
uv run --frozen python scripts/mcp_client.py login
uv run --frozen python scripts/mcp_client.py connections
uv run --frozen python scripts/mcp_client.py query --connection oracle-develop \
  --sql 'SELECT 1 AS HEALTH_CHECK FROM DUAL'
```

If another local service already uses 8080, generate the lab with
`--keycloak-port 8081` in a fresh checkout and pass
`--issuer http://localhost:8081/realms/oracle-mcp` before the command in
each bundled OAuth client invocation. The gateway still listens on
8010 unless you also change its port.

Stop the lab with the same Compose files. The lab and the full
acceptance suite use some of the same Compose project and network
names, so stop the lab before running the acceptance suite.

```bash
docker compose -f compose.yaml -f compose.keycloak.yaml -f compose.synthetic.yaml down
E2E_ENCRYPTION_KEYS=unused docker compose --env-file infra/keycloak/.env \
  -f infra/testing/compose.yaml down
docker compose --env-file infra/keycloak/.env -f infra/keycloak/compose.yaml down
```

For real multi-user access, see
[Oracle-backed OAuth and external Keycloak](authentication.md).
