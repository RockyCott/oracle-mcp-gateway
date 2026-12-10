# Troubleshooting

Work from the gateway outward. Check Docker, the HTTP process, PostgreSQL,
authentication, then the Oracle listener and database privileges.

```bash
docker info --format '{{.ServerVersion}}'
docker compose config --quiet
docker compose ps -a
docker compose logs --tail=100 app migrate postgres
curl -fsS http://localhost:8010/healthz
curl -fsS http://localhost:8010/readyz
```

Use the Compose files and port from your actual setup. In a Keycloak
deployment, also check that its issuer discovery URL responds from the
client network. Use the response or tool correlation ID when looking up
server logs.

| Symptom | Check |
| --- | --- |
| Docker cannot connect or reports a port conflict | Start the Docker engine and check what is using port 8010. Change the published port and public base URL together. |
| Gateway is not ready | Check the `migrate` exit code, PostgreSQL credentials, and registry synchronization logs. For external PostgreSQL, test network reachability from both containers. |
| Readiness succeeds but Oracle queries fail | Readiness verifies gateway state. Run the listener and login diagnostic below for the selected target. Verify host, port, service name or SID, TLS, and grants. |
| Initialization returns 401 | Check `/mcp` and the mode. In personal mode use the generated MCP bearer. In Keycloak mode use a current access token with the configured audience, issuer, `azp`, and scopes. |
| OAuth redirect or discovery fails | Check the advertised public URL, the exact callback on the appropriate client, and the issuer's public and internal network paths. In Oracle-backed mode choose dynamic registration with the bundled client. |
| Browser shows no Oracle login target | In Oracle-backed mode, enable the trusted development target, set `authentication_enabled: true`, and add its ID to `ORACLE_MCP_ORACLE_AUTH_CONNECTION_IDS`. |
| `list_connections` is empty | Check `get_current_identity`, the user's gateway roles, and whether the target is enabled. Keycloak sign-in by itself grants no gateway roles. |
| The tool returns `action_required` | Open the returned `action.url` or go to **My Oracle accounts** in the portal. Add the account or update the saved password for that database. |
| A new chat asks to sign in | Use the same saved MCP connection and client profile. In local mode check that the client still provides the access key in its Authorization header. If Oracle itself needs you to sign in again, check the account status and expiry in the portal. |
| A read stops before I get all rows | Check `data.truncated`, the target's row and byte limits, and any `max_rows` sent by the client. Page the results if needed. [Query limits](operations.md#query-limits) |
| A read is denied or truncated | Verify the Oracle grants, gateway roles, schema and object allowlists, and query policy. Check the effective row and response limits with `get_query_limits`. |
| A production change cannot execute | The production deployment rejects production writes. Use the portal for review and your DBA's approved execution procedure. |
| Hundreds of requests are reported from one IP | Verify reverse proxy forwarding and `ORACLE_MCP_TRUSTED_PROXY_IPS`, then inspect the per-process rate limit. |

## Test a registered Oracle listener and login

Run the diagnostic inside the gateway container, where the same registry
and network are available. It prompts for the Oracle username and hides the
password input.

```bash
docker compose exec app python scripts/check_oracle_connection.py --connection oracle-develop
```

Success reports that DNS, TCP, authentication, and `SELECT 1 FROM DUAL`
passed. If it fails, compare the target's descriptor with your DBA's
connection details. Then verify the same user through MCP to include
gateway policy and audit in the test. Share the correlation ID and
non-sensitive errors when asking for help.
