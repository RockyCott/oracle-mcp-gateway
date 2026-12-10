# Getting started

Run commands from the repository root in Bash or Zsh. On Windows, use
Docker Desktop with WSL and run the commands from your Linux shell.

## 1. Install and check prerequisites

Install Git, Docker Engine or Docker Desktop with the Compose plugin,
Python 3.12–3.14, and curl. You need [uv](https://docs.astral.sh/uv/)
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

### 2. Clone and generate local settings

```bash
git clone https://github.com/RockyCott/oracle-mcp-gateway.git
cd oracle-mcp-gateway
python3 scripts/bootstrap_local.py
```

Run only the last command if you already have this checkout. Bootstrap
creates `.env`, `secrets/`, and `config/connections.local.yaml`. If you
run it again, it keeps the files and keys you already have. Keep
`.env` and `secrets/` private.

### Register your Oracle database

Ask your database administrator for the **hostname**, **listener port**,
**service name** or **SID**, and **schemas** you are allowed to read.
Open `config/connections.local.yaml` in your editor. Here is an example
of the first entry after editing it.

```yaml
connections:
  - id: oracle-develop
    display_name: Oracle Development
    environment: develop
    host: oracle-dev.example.com
    port: 1521
    service_name: appdev.example.com
    credential_strategy: personal
    enabled: true
    authentication_enabled: false
    allowed_schemas: [APP_DATA]
    allowed_operations: [metadata, read]
    max_rows: 5000
```

- Replace `oracle-dev.example.com`, `1521`, `appdev.example.com`, and
  `APP_DATA` with your actual values. If your administrator gives you a
  SID, replace the `service_name` line with `sid: YOUR_SID`.
- Use a hostname or IP for `host`. For an Oracle database that runs on
  the same computer as Docker, use the host address visible from the
  container. [Oracle network and TLS](operations.md#oracle-network-and-tls)
- Repeat the entry for each additional database and give it a unique
  `id`. To use the supplied production entry, fill in its values, set
  explicit schemas, and change its `enabled` value to `true`.
- Enter your Oracle username and password in the browser in step 4.
  The YAML file only holds the database address and settings.

### 3. Start the containers

```bash
docker compose build migrate
docker compose up -d --wait
curl -fsS http://localhost:8010/readyz
```

The first build may take a few minutes. Readiness should return
`{"status":"ready","registered_connections":1}` for one enabled
database. Check `docker compose ps -a` if it fails. **postgres** and
**app** should be healthy and **migrate** should exit with code 0.
[Startup troubleshooting](troubleshooting.md)

### 4. Sign in on the portal

1. Open the portal at the URL below. Copy the value after
   `ORACLE_MCP_LOCAL_MCP_TOKEN=` in the project's `.env` file and paste
   it into **Local access key**. [Open the portal](http://localhost:8010/portal)
2. Open **My Oracle accounts**, then choose **Add account** next to your
   database. Enter the Oracle username and password for that database.
3. Keep **Until you remove access**, or choose **For 30 days**. Click
   **Check and save account**. Repeat this step for each additional
   Oracle database you want to use.

To update a password or remove access later, return to **My Oracle
accounts**. Signing out of the portal closes the browser session.
Stopping with `docker compose down` keeps your accounts in PostgreSQL.
Keep the `postgres-data` volume and the same files in `secrets/` when you
recreate the containers.

### Verify the MCP and the Oracle login

In the assistant you run on this computer, save a **Streamable HTTP**
server with URL `http://localhost:8010/mcp` and the header
`Authorization: Bearer <local access key>`. Use the same key from step 4.
Ask the assistant to call `list_connections` and confirm your database
ID. Then ask it to call `execute_query` using that ID.

```json
{
  "connection_id": "oracle-develop",
  "sql": "SELECT 1 AS HEALTH_CHECK FROM DUAL"
}
```

A successful result contains `"status":"success"` and
`"rows":[["1"]]`. Start another chat with the same saved MCP connection
and repeat the query to verify that it uses the linked account.
[Client-specific settings](clients.md) · [Oracle connection diagnostics](troubleshooting.md)

For a terminal-only check, install uv and use the bundled client. At the
hidden prompt, paste your local access key, then press Enter.
[Install uv](https://docs.astral.sh/uv/)

```bash
uv sync --frozen
printf 'Local access key: '
IFS= read -rs ORACLE_MCP_ACCESS_TOKEN
printf '\n'
export ORACLE_MCP_ACCESS_TOKEN
uv run --frozen python scripts/mcp_client.py --bearer connections
uv run --frozen python scripts/mcp_client.py --bearer query \
  --connection oracle-develop --sql 'SELECT 1 AS HEALTH_CHECK FROM DUAL'
unset ORACLE_MCP_ACCESS_TOKEN
```

If you chose a different port or database ID, update those arguments and
pass `--url http://localhost:PORT/mcp` before `--bearer`.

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
