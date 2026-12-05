"""Real PostgreSQL, freshly migrated. Refuses anything that is not a disposable database."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from sqlalchemy import text

from oracle_mcp.application.connection_sync import ConnectionSynchronizer
from oracle_mcp.config.settings import Settings, get_settings
from oracle_mcp.container import Container, build_container
from oracle_mcp.domain.identity import AuthenticationProvider, Principal

ROOT = Path(__file__).resolve().parents[2]
URL = os.environ.get("ORACLE_MCP_TEST_DATABASE_URL", "")


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if URL:
        parts = urlsplit(URL)
        if parts.hostname not in {"localhost", "127.0.0.1", "postgres"} or parts.path != "/test":
            raise pytest.UsageError("integration tests require a disposable database named test")
        return
    for item in items:
        if "tests/integration" in str(item.path):
            item.add_marker(pytest.mark.skip(reason="run scripts/run_integration_tests.py"))


@pytest.fixture(scope="session")
def alembic_config() -> Config:
    os.environ["ORACLE_MCP_DATABASE_URL"] = URL
    os.environ["ORACLE_MCP_ENVIRONMENT"] = "test"
    get_settings.cache_clear()
    return Config(str(ROOT / "alembic.ini"))


@pytest.fixture(scope="session")
def migrated(alembic_config: Config) -> None:
    command.upgrade(alembic_config, "head")


@pytest.fixture
def settings() -> Settings:
    return Settings(
        environment="test",
        auth_provider="oracle",
        database_url=URL,
        encryption_keys=f"test-1:{Fernet.generate_key().decode()}",
        web_session_secret="synthetic-session-secret-0123456789",
        connections_config_path=ROOT / "infra/testing/connections.synthetic.yaml",
        prod_shared_username="MCP_READONLY",
        prod_shared_password="synthetic",
        throttle_attempts=3,
        _env_file=None,
    )


@pytest.fixture
async def container(migrated: None, settings: Settings) -> AsyncIterator[Container]:
    built = build_container(settings)
    async with built.engine.begin() as connection:
        await connection.execute(text("SET LOCAL oracle_mcp.audit_retention = 'on'"))
        tables = (
            await connection.execute(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                    "AND tablename NOT IN ('alembic_version', 'audit_events', 'roles')"
                )
            )
        ).scalars()
        names = ", ".join(tables)
        await connection.execute(text("DELETE FROM audit_events"))
        await connection.execute(text(f"TRUNCATE {names} CASCADE"))
    await ConnectionSynchronizer(built.sessions, built.credentials.cipher()).synchronize(
        built.registry
    )
    yield built
    await built.close()


@pytest.fixture
def make_principal() -> Callable[..., Principal]:
    def build(
        subject: str = "ada",
        *,
        roles: frozenset[str] = frozenset({"oracle-developer", "oracle-production-user"}),
        browser: bool = False,
        session_id: str | None = "session-1",
    ) -> Principal:
        return Principal(
            internal_id=None,
            provider=AuthenticationProvider.KEYCLOAK,
            external_subject=subject,
            authority="https://identity.example/realm",
            display_name=subject,
            roles=roles,
            scopes=frozenset() if browser else frozenset({"oracle:read", "oracle:change"}),
            session_id=session_id,
            scope_limited=not browser,
        )

    return build
