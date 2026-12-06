# Local Keycloak

Run the repository bootstrap script to generate the private environment and
create the identity network. Start the local service from the repository root.

```bash
python3 scripts/bootstrap_local.py --auth-provider keycloak
docker compose --env-file infra/keycloak/.env -f infra/keycloak/compose.yaml up -d --wait
```

The console is available at `http://localhost:8080/admin/` with username
`admin` and the generated `KEYCLOAK_ADMIN_PASSWORD` in this directory's
private `.env`. Demo users share the generated `LOCAL_USER_PASSWORD`.
The default realm contains the public desktop client `oracle-mcp` and the
confidential portal client `oracle-mcp-web`.

The realm import runs when the realm is created. Keep the volume and its
private environment together. Use a separately secured provider for remote
or production access.
