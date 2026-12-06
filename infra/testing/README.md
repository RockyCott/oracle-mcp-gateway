# Synthetic test environment

This directory provisions disposable PostgreSQL and Oracle Free databases
with synthetic data. Use the host override for loopback port mappings. The
synthetic Compose override supplies the target registry to the MCP service.

Run the PostgreSQL integration suite independently.

```bash
uv run python scripts/run_integration_tests.py
```

Start the local Keycloak realm before running acceptance tests.

```bash
python3 scripts/bootstrap_local.py --auth-provider keycloak
docker compose --env-file infra/keycloak/.env -f infra/keycloak/compose.yaml up -d --wait
uv run python scripts/run_e2e.py
```

The acceptance runner recreates its disposable test stack. Keep personal or
persistent database state in a separate Compose project.
