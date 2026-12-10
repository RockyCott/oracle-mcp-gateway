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
| Run it on my computer with my own Oracle account | `local` | [Run the personal quickstart](#personal-quickstart). |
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

Install Git, Python 3.12–3.14, and Docker with Compose. Start Docker
and connect to your VPN if your Oracle database requires it.
[Install Docker Compose](https://docs.docker.com/compose/install/)

1. Clone the repository and generate your local settings.

   ```bash
   git clone https://github.com/RockyCott/oracle-mcp-gateway.git
   cd oracle-mcp-gateway
   python3 scripts/bootstrap_local.py
   ```

2. Open `config/connections.local.yaml`. For the first database, replace
   `host`, `port`, `service_name`, and `allowed_schemas` with the values
   from your database administrator. Leave the example production entry
   disabled until you have its details.
   [See a filled-in example](docs/getting-started.md#register-your-oracle-database)

3. Start the gateway.

   ```bash
   docker compose build migrate
   docker compose up -d --wait
   ```

4. Open the portal. Paste the value of `ORACLE_MCP_LOCAL_MCP_TOKEN` from
   `.env` as the **Local access key**. Under **My Oracle accounts**, choose
   **Add account** next to the database and enter your Oracle username
   and password. **Until you remove access** is selected by default.
   Choose **For 30 days** if you want that database sign-in to expire.
   [Open the portal](http://localhost:8010/portal)

5. Add `http://localhost:8010/mcp` to your local assistant as a
   **Streamable HTTP** connection. Set its `Authorization` header to
   `Bearer <local access key>` and save the configuration for future chats.
   Ask the assistant to list the databases and run
   `SELECT 1 AS HEALTH_CHECK FROM DUAL` on your selected target.
   [Client setup](docs/clients.md) · [First query](docs/getting-started.md#verify-the-mcp-and-the-oracle-login)

The database accounts are encrypted and saved in the gateway. New chats
reuse the same assistant configuration and saved accounts. The default
query limit is **5,000 rows per database**. The response-size limit can
stop a wide result sooner. [Query limits](docs/operations.md#query-limits)

### Set it up with an AI assistant

Copy this prompt into Codex, Claude, or another assistant that can run
commands on your computer.

> Set up Oracle MCP Gateway in personal Docker mode using this README.
> Check that Git, Python and Docker Compose are installed, clone the
> repository if needed, and run the bootstrap script. Pause when I need
> to edit `config/connections.local.yaml`. Tell me the exact file and
> which fields to fill in. Once I confirm, start the containers and check
> readiness. Show me the portal URL, where to find my local access key,
> and where to enter my Oracle login. Keep all secrets out of the chat.
> Help me configure the local MCP connection and run a read-only
> `SELECT 1` to confirm it works.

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
