# Use the Oracle MCP

First [connect your client](clients.md). Each operation names its target
explicitly. Start with `list_connections` and use its `connection_id` to
select the database you intend to query.

## Discover a schema

> Show the development targets I can use. For `oracle-develop`, list the
> schemas and describe the columns and constraints of a table I choose.

1. Call `list_connections` and `get_connection` to see targets, limits,
   and supported operations for this identity.
2. Call `list_schemas`, then `list_objects` or `list_tables` for a selected
   schema. Use the returned owner and object names with `describe_table`
   and `list_dependencies`.
3. If a result has `status: action_required`, open only the returned
   `action.url` in your browser and finish linking or reauthentication.
   Verify with `list_my_accounts`.

A client that can read resources can open
`oracle://connections/<connection-id>/capabilities`. The template returns
policy, limits and permissions for that identity without reading Oracle
rows or disclosing the Oracle descriptor. Select a connection with
`list_connections` first. Use `get_connection` for the same information
on a tool-only client. The static guidance resource is
`oracle://policies/safety`. The `explore_database` MCP prompt accepts an
explicit `connection_id`.

## Run a bounded read

> On `oracle-develop`, check the account with a query that returns one row.

Call `execute_query` with the target ID and
`SELECT 1 AS HEALTH_CHECK FROM DUAL`. For an investigation, inspect the
columns first and then bind filter values. The example below assumes the
account can read `APP_DATA.ORDERS`.

```json
{
  "connection_id": "oracle-develop",
  "sql": "SELECT ORDER_ID, STATUS FROM APP_DATA.ORDERS WHERE STATUS = :state ORDER BY ORDER_ID",
  "binds": {"state": "PENDING"},
  "max_rows": 25
}
```

Use `validate_query` with the same ID and SQL to check policy before
`execute_query`. Replace the schema and column names with metadata from
your target. The gateway uses a read-only transaction and enforces
time, row, and response-size limits. Look for `data.truncated` and report
when the result is incomplete. Some Oracle types, including decimal
numbers, are returned as strings to preserve precision.

The default result limit is 5,000 rows. The configured target and
response-size limits can return fewer rows. If `data.truncated` is
true, select just the columns you need and page the results with
`ORDER BY` on a unique column and `OFFSET :offset ROWS FETCH NEXT :size ROWS ONLY`.
[Change the row limit](operations.md#query-limits)

## Compare schemas

> Compare the structure of the authorized development and production
> schemas. Show missing tables and columns without copying rows.

Confirm both connection IDs and both schema owners. Start with
`compare_schemas`. Use `compare_tables` for selected tables to inspect
columns, constraints, indexes, and triggers. `generate_schema_diff`
returns an additive SQL proposal for review. The gateway authorizes
each side independently, and proposals require a separate change workflow.

## Review a change

> Prepare a draft for this change in development and show the expected
> impact. Wait for my review before submitting it.

1. Call `validate_change` to classify the statement, then `prepare_change`
   to save a draft bound to the target, account, and exact statement.
   Review its fingerprint, risk, warnings, and any row estimate.
2. Call `request_approval` when the requester is ready to submit.
3. In the portal, open `/portal/requests/<request-id>` or the URL in
   the result. An authorized reviewer approves or rejects it. A production
   request requires a reviewer other than its requester.
4. Check `get_change_request`. Where execution is enabled and explicitly
   requested, call `execute_approved_change` once with the approved ID.
   This deployment's production configuration disables production execution.
5. Review execution evidence and use the same ID to look up the result later.
   If the outcome is unknown, verify the actual database state and reconcile
   it from the portal. Oracle DDL can commit implicitly.

## Use the bundled Agent Skills

| Skill | Use |
| --- | --- |
| `oracle-schema-exploration` | Discover and compare authorized schemas. |
| `oracle-bounded-query` | Build and validate a parameterized, limited read. |
| `oracle-change-review` | Draft, submit, review, and check a change's outcome. |

On a Skills-enabled client, ask it to load one of these skills by name.
A resource-capable client can open `skill://<name>/SKILL.md` and read the
individual referenced files. Tool-only clients can follow the workflows
above. The skill content provides instructions. Gateway roles, scopes,
target controls, and browser approvals still govern execution.

To inspect the catalog with the pinned Python client, run this from the
checkout with `ORACLE_MCP_ACCESS_TOKEN` set to a valid access token and
`ORACLE_MCP_CLIENT_URL` set if using a non-default URL.

```bash
uv run --frozen python - <<'PY'
import asyncio
import os

from fastmcp import Client
from fastmcp.skills import SkillsClientExtension


async def main():
    url = os.environ.get("ORACLE_MCP_CLIENT_URL", "http://localhost:8010/mcp")
    token = os.environ["ORACLE_MCP_ACCESS_TOKEN"]
    async with Client(url, auth=token, extensions=[SkillsClientExtension()]) as client:
        for entry in await client.list_skills():
            print(entry.frontmatter.name, entry.uri)


asyncio.run(main())
PY
```

`ORACLE_MCP_CLIENT_URL` in this example is a shell variable for the snippet.
Use `client.read_skill(entry.uri)` to download the manifest and files.
The client checks their digests. `skill.to_directory(path)` writes a
local copy to a folder named after the skill. Review it before installing
in a client-managed skills directory and refresh it when updating the
server. [Agent Skills specification](https://agentskills.io/specification) · [FastMCP skill discovery](https://gofastmcp.com/docs/servers/skills)

For maintainers, edit the [packaged skills](../src/oracle_mcp/skills).
Use matching folder and frontmatter names, link supporting files with
relative paths, and verify that tools referenced by the skill exist.
