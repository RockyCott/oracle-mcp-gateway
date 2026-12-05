# Configuration and operations

## Configure targets

Start from [the example registry](../config/connections.example.yaml). The
bootstrap script copies it to `config/connections.local.yaml`. Set
`ORACLE_MCP_CONNECTIONS_CONFIG_HOST_PATH` to the registry mounted by Compose,
or `ORACLE_MCP_CONNECTIONS_CONFIG_PATH` when running directly on the host.
Each destination controls its driver, credential strategy, allowed schemas,
operation categories, timeouts and query size. Keep real descriptors and
secrets in local, untracked files.

Use `ORACLE_MCP_DATABASE_URL` for the application PostgreSQL database and
`ORACLE_MCP_ENCRYPTION_KEYS` for the credential keyring. Compose mounts
generated values under `/run/secrets`. Sensitive settings such as passwords,
encryption keys and the personal bearer accept a `_FILE` setting. Keep
encryption keys separate from PostgreSQL backups.

```bash
uv run python scripts/validate_config.py
curl -fsS http://localhost:8010/readyz
```

## Read and compare

Use `list_connections` to find targets. The other tools accept an explicit
connection ID. SQL is parsed, checked against the read policy, executed within
a read-only transaction and bounded by server and target limits. Comparison
uses the independently authorized connection for each side. Generated SQL
is a proposal for review.

## Approved changes

1. Call `prepare_change` to validate the statement and inspect the request.
2. Call `request_approval` and open the approval page in the portal.
3. An authorized reviewer makes the browser decision. Production decisions
   require a different reviewer from the requester.
4. Call `execute_approved_change` once with the approved request ID.
5. If the outcome is unknown, verify it in Oracle before taking further action.

Production execution is disabled by default. The execute path revalidates
the request fingerprint, credential version, target, approval and SQL policy.
Audit persistence is required for execution.

## Maintain the deployment

Run Alembic migrations once before starting each new version. Back up the
database and maintain the decryption keyring before a schema or key change.
Keep access logs free of URLs that carry browser capability tokens. When
changing a target descriptor, reconcile its existing credentials since
previously validated bindings may be invalidated.
