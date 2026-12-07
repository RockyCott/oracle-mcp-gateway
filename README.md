# Oracle MCP Gateway

<p align="center">
  <img
    src="docs/assets/oracle-mcp-gateway.png"
    alt="Oracle MCP Gateway - AI assistants connected to Oracle DB"
    width="100%"
  />
</p>

**One MCP endpoint for multiple Oracle databases and multiple users.**

Connect an AI assistant to an allowlisted set of Oracle databases. Users can link
their own database credentials. Shared read-only access is optional. Administrators can review access
and audit events in a web portal. SQL reads run inside read-only transactions,
and changes use a separate approval workflow.

| Feature | What it gives you |
|---|---|
| Multiple targets | Explicit connection IDs for each operation, with per-target schemas, limits and policies |
| User isolation | Credentials, sessions and connection pools scoped to the authenticated user |
| Three sign-in modes | Keycloak OAuth, Oracle-backed browser sign-in, or a personal loopback bearer |
| Database exploration | Schema and object discovery, bounded queries, plan inspection and structural comparisons |
| Controlled changes | Prepare, review, approve and execute a change at most once |
| Browser portal | Link accounts, review sessions, manage permissions and inspect the audit log |

```mermaid
flowchart LR
  Client["MCP client"] --> Gateway["Oracle MCP Gateway"]
  Browser["Browser portal"] --> Gateway
  Identity["Keycloak or Oracle sign-in"] --> Gateway
  Gateway --> State[("PostgreSQL audit and state")]
  Gateway --> Development[("Oracle development")]
  Gateway --> Production[("Oracle production")]
```

## Choose a setup

| I want to… | Mode | First step |
| --- | --- | --- |
| Run it on my computer with my own Oracle account | `local` | [Start one read-only gateway](docs/getting-started.md#personal-mode-with-your-oracle-account). |
| Let several users sign in with their Oracle accounts, without Keycloak | `oracle` | [Enable Oracle-backed browser sign-in](docs/authentication.md#oracle-backed-oauth). |
| Try a multi-user setup without using real data | `keycloak` | [Run the synthetic lab](docs/getting-started.md#try-the-synthetic-lab). |
| Deploy for a team with centralized sign-in | `keycloak` | [Deploy over HTTPS](docs/deployment.md) and [onboard users](docs/authentication.md#onboard-and-offboard-users). |

The gateway uses two kinds of database. **PostgreSQL** stores gateway
state, sessions, and audit records. Compose can start it for you.
**Oracle** is the target whose schemas and data you want to inspect.
Register its hostname, listener port, and service name in a local
YAML file. The authentication mode determines how each user's Oracle
credentials are supplied. The same mode applies to an entire gateway.

## Personal quickstart

Install [Docker with Compose](https://docs.docker.com/compose/install/),
Git, and Python 3.12 or later. Run `docker info` and
`docker compose version` to check that the Docker engine and Compose
are available.

```bash
git clone https://github.com/RockyCott/oracle-mcp-gateway.git
cd oracle-mcp-gateway
python3 scripts/bootstrap_local.py --auth-provider local
```

Edit **two files**.

- In `.env`, set `ORACLE_MCP_AUTH_PROVIDER=local`,
  `ORACLE_MCP_LOCAL_CONNECTION_ID=oracle-develop`, and fill in
  `ORACLE_MCP_LOCAL_USERNAME` and `ORACLE_MCP_LOCAL_PASSWORD`.
  Keep the generated `ORACLE_MCP_LOCAL_MCP_TOKEN` for the client.
- In `config/connections.local.yaml`, edit the `oracle-develop` entry.
  Set its `host`, `port`, `service_name` (or `sid`), and
  `allowed_schemas`. Use an account with the database grants needed
  for your reads. [Target configuration example](docs/getting-started.md#register-your-oracle-database)

```bash
docker compose build migrate
docker compose up -d --wait
curl -fsS http://localhost:8010/readyz
```

Expect `{"status":"ready","registered_connections":1}`. That means
PostgreSQL and the gateway registry are ready. Add
`http://localhost:8010/mcp` to a Streamable HTTP client and configure
`Authorization: Bearer <ORACLE_MCP_LOCAL_MCP_TOKEN>` with the generated
value. Call `list_connections`, then run a [read-only query](docs/getting-started.md#verify-the-mcp-and-the-oracle-login)
to check the actual Oracle login. The Oracle password stays on the server.

## Where to go next

| Topic | Guide |
| --- | --- |
| Start, connect, and verify each layer | [Getting started](docs/getting-started.md) |
| Direct Oracle sign-in, Keycloak, roles, and account linking | [Authentication](docs/authentication.md) |
| Manage connections, accounts, sessions, approvals, and audit | [Portal and operations](docs/operations.md) |
| Public HTTPS, external PostgreSQL, backups, and image upgrades | [Deployment](docs/deployment.md) |
| Configure your MCP client | [Clients and compatibility](docs/clients.md) |
| Use tools, resources, prompts, and skills | [Usage guide](docs/usage.md) |
| Diagnose installation, login, and connection errors | [Troubleshooting](docs/troubleshooting.md) |
| Design decisions, release research, and verification | [Modernization report](docs/modernization.md) |

See [CONTRIBUTING](CONTRIBUTING.md) for development and tests and
[SECURITY](SECURITY.md) for vulnerability reporting. [MIT License](LICENSE)
