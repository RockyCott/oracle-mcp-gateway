"""Explicit composition root shared by the HTTP application and the scripts."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from oracle_mcp.application.account_linking import AccountLinkService
from oracle_mcp.application.account_service import AccountService
from oracle_mcp.application.admin_service import AdminService
from oracle_mcp.application.authorization import AuthorizationService
from oracle_mcp.application.change_service import ChangeService
from oracle_mcp.application.client_access_service import ClientAccessService
from oracle_mcp.application.comparison_service import ComparisonService
from oracle_mcp.application.credential_service import CredentialService
from oracle_mcp.application.identity_service import IdentityService
from oracle_mcp.application.metadata_service import MetadataService
from oracle_mcp.application.operations import OracleOperations
from oracle_mcp.application.query_service import QueryService
from oracle_mcp.application.registry import ConnectionRegistry
from oracle_mcp.application.session_service import WebSessionService
from oracle_mcp.config import Settings
from oracle_mcp.domain.identity import AuthenticationProvider
from oracle_mcp.domain.sql import SQLValidator
from oracle_mcp.infrastructure.oracle.manager import OraclePoolManager
from oracle_mcp.infrastructure.postgres.database import create_engine, create_session_factory
from oracle_mcp.infrastructure.postgres.repositories import (
    AuditRepository,
    LoginTransactionRepository,
    PostgresChallengeRepository,
    PrincipalRepository,
    ThrottleRepository,
)


@dataclass(frozen=True, slots=True)
class Container:
    settings: Settings
    registry: ConnectionRegistry
    engine: AsyncEngine
    sessions: async_sessionmaker[AsyncSession]
    authorization: AuthorizationService
    identities: IdentityService
    audit: AuditRepository
    throttle: ThrottleRepository
    transactions: LoginTransactionRepository
    pools: OraclePoolManager
    queries: QueryService
    credentials: CredentialService
    operations: OracleOperations
    metadata: MetadataService
    comparison: ComparisonService
    changes: ChangeService
    accounts: AccountService
    web_sessions: WebSessionService
    admin: AdminService
    client_accesses: ClientAccessService

    async def close(self) -> None:
        await self.pools.close()
        await self.engine.dispose()


def build_container(settings: Settings) -> Container:
    registry = ConnectionRegistry.from_yaml(settings.connections_config_path)
    if settings.auth_provider is AuthenticationProvider.LOCAL and settings.local_connection_id:
        registry = registry.for_personal_mode(settings.local_connection_id)
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    authorization = AuthorizationService()
    audit = AuditRepository(sessions)
    throttle = ThrottleRepository(
        sessions, attempts=settings.throttle_attempts, window_seconds=settings.throttle_window
    )
    pools = OraclePoolManager(settings)
    queries = QueryService(settings, SQLValidator(max_sql_bytes=settings.max_sql_bytes))
    credentials = CredentialService(settings, sessions)
    operations = OracleOperations(registry, authorization, credentials, pools, queries, audit)
    metadata = MetadataService(operations, queries)
    challenges = PostgresChallengeRepository(sessions)
    return Container(
        settings=settings,
        registry=registry,
        engine=engine,
        sessions=sessions,
        authorization=authorization,
        identities=IdentityService(PrincipalRepository(sessions), settings),
        audit=audit,
        throttle=throttle,
        transactions=LoginTransactionRepository(sessions, credentials.cipher),
        pools=pools,
        queries=queries,
        credentials=credentials,
        operations=operations,
        metadata=metadata,
        comparison=ComparisonService(operations, metadata),
        changes=ChangeService(
            settings, sessions, registry, authorization, credentials, pools, queries, operations,
            audit,
        ),
        accounts=AccountService(
            settings, registry, authorization, credentials,
            AccountLinkService(challenges, settings.account_link_ttl),
            challenges, throttle, pools, audit,
        ),
        web_sessions=WebSessionService(settings, sessions),
        admin=AdminService(sessions, authorization, audit),
        client_accesses=ClientAccessService(sessions),
    )  # fmt: skip
