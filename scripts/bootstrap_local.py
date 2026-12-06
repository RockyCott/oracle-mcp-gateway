#!/usr/bin/env python3
"""Create local-only secrets and environment files. Existing values are kept."""

from __future__ import annotations

import argparse
import base64
import os
import secrets
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECRETS = ROOT / "secrets"


def write_private(path: Path, value: str, mode: int = 0o600) -> bool:
    if path.exists():
        return False
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(value)
    os.chmod(path, mode)
    return True


def secret(name: str, value: str) -> str:
    """Compose bind-mounts secret files, and the container runs as another user.

    The directory is 0700, so the files stay private on the host even though the
    container user must be able to read them.
    """
    path = SECRETS / name
    write_private(path, value, 0o644)
    return path.read_text(encoding="utf-8").strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8010)
    parser.add_argument("--keycloak-port", type=int, default=8080)
    parser.add_argument(
        "--auth-provider", choices=("local", "oracle", "keycloak"), default="keycloak"
    )
    arguments = parser.parse_args()

    SECRETS.mkdir(mode=0o700, exist_ok=True)
    os.chmod(SECRETS, 0o700)
    password = secret("postgres_password", secrets.token_urlsafe(24))
    secret("database_url", f"postgresql+asyncpg://oracle_mcp:{password}@postgres:5432/oracle_mcp")
    encryption_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    secret("encryption_keys", f"local-1:{encryption_key}")
    secret("web_session_secret", secrets.token_urlsafe(48))
    web_client = secret("web_client_secret", secrets.token_urlsafe(32))
    secret("metrics_token", secrets.token_urlsafe(32))
    # An operator fills both files to enable the shared production read account.
    secret("prod_shared_username", "")
    secret("prod_shared_password", "")

    base_url = f"http://localhost:{arguments.port}"
    realm = f"http://localhost:{arguments.keycloak_port}/realms/oracle-mcp"
    write_private(
        ROOT / "infra/keycloak/.env",
        "\n".join(
            (
                f"KEYCLOAK_PORT={arguments.keycloak_port}",
                f"KEYCLOAK_PUBLIC_URL=http://localhost:{arguments.keycloak_port}",
                f"KEYCLOAK_DB_PASSWORD={secrets.token_urlsafe(24)}",
                f"KEYCLOAK_ADMIN_PASSWORD={secrets.token_urlsafe(18)}",
                f"LOCAL_USER_PASSWORD={secrets.token_urlsafe(12)}",
                f"ORACLE_MCP_PUBLIC_BASE_URL={base_url}",
                f"ORACLE_MCP_WEB_CLIENT_SECRET={web_client}",
                "",
            )
        ),
    )
    registry = ROOT / "config/connections.local.yaml"
    if not registry.exists():
        shutil.copyfile(ROOT / "config/connections.example.yaml", registry)
        print("Created config/connections.local.yaml: register your Oracle targets there.")
    personal_settings = (
        (
            "ORACLE_MCP_LOCAL_CONNECTION_ID=oracle-develop",
            "ORACLE_MCP_LOCAL_USERNAME=",
            "ORACLE_MCP_LOCAL_PASSWORD=",
            f"ORACLE_MCP_LOCAL_MCP_TOKEN={secrets.token_urlsafe(32)}",
        )
        if arguments.auth_provider == "local"
        else ()
    )
    created = write_private(
        ROOT / ".env",
        "\n".join(
            (
                "ORACLE_MCP_ENVIRONMENT=development",
                f"ORACLE_MCP_HTTP_PORT={arguments.port}",
                f"ORACLE_MCP_PUBLIC_BASE_URL={base_url}",
                f"ORACLE_MCP_ALLOWED_ORIGINS={base_url}",
                f"ORACLE_MCP_AUTH_PROVIDER={arguments.auth_provider}",
                f"ORACLE_MCP_OIDC_REALM_URL={realm}",
                "ORACLE_MCP_CONNECTIONS_CONFIG_HOST_PATH=./config/connections.local.yaml",
                "ORACLE_MCP_PROD_SHARED_ENABLED=false",
                *personal_settings,
                "",
            )
        ),
    )
    docker = shutil.which("docker")
    if docker and arguments.auth_provider == "keycloak":
        subprocess.run(  # noqa: S603
            [docker, "network", "create", "oracle-mcp-gateway-identity"],
            capture_output=True,
            check=False,
        )
    print("Created .env." if created else "Kept the existing .env.")
    print("Local secrets are ready in secrets/ and infra/keycloak/.env (never commit them).")
    if created and arguments.auth_provider == "local":
        print("Set ORACLE_MCP_LOCAL_USERNAME and ORACLE_MCP_LOCAL_PASSWORD in .env.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
