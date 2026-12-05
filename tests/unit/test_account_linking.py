import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from oracle_mcp.application.account_linking import AccountLinkService, InMemoryChallengeRepository
from oracle_mcp.domain.account_linking import ChallengeStatus
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal


def principal(subject: str = "subject", session_id: str = "session") -> Principal:
    return Principal(
        internal_id=None,
        provider=AuthenticationProvider.KEYCLOAK,
        external_subject=subject,
        authority="issuer",
        display_name=None,
        roles=frozenset(),
        scopes=frozenset(),
        session_id=session_id,
    )


@pytest.mark.asyncio
async def test_challenge_is_single_use_and_never_stores_raw_token() -> None:
    service = AccountLinkService(InMemoryChallengeRepository(), ttl_seconds=600)
    challenge, token = await service.issue(principal(), "oracle-develop")
    assert token not in challenge.token_hash
    consumed = await service.consume(token, principal(), "oracle-develop")
    assert consumed.status is ChallengeStatus.CONSUMED
    with pytest.raises(OracleMCPError, match="no longer pending"):
        await service.consume(token, principal(), "oracle-develop")


@pytest.mark.asyncio
async def test_challenge_isolated_by_principal_connection_and_session() -> None:
    service = AccountLinkService(InMemoryChallengeRepository(), ttl_seconds=600)
    _, token = await service.issue(principal(), "oracle-develop")
    for other, connection in (
        (principal(subject="other"), "oracle-develop"),
        (principal(session_id="other"), "oracle-develop"),
        (principal(), "oracle-production"),
    ):
        with pytest.raises(OracleMCPError) as error:
            await service.consume(token, other, connection)
        assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_expired_challenge_fails_closed() -> None:
    service = AccountLinkService(InMemoryChallengeRepository(), ttl_seconds=60)
    issued_at = datetime.now(UTC)
    _, token = await service.issue(principal(), "oracle-develop", now=issued_at)
    with pytest.raises(OracleMCPError) as error:
        await service.consume(
            token,
            principal(),
            "oracle-develop",
            now=issued_at + timedelta(seconds=60),
        )
    assert error.value.code == "ACCOUNT_LINK_CHALLENGE_EXPIRED"


@pytest.mark.asyncio
async def test_concurrent_consumption_has_exactly_one_winner() -> None:
    service = AccountLinkService(InMemoryChallengeRepository(), ttl_seconds=600)
    _, token = await service.issue(principal(), "oracle-develop")
    results = await asyncio.gather(
        service.consume(token, principal(), "oracle-develop"),
        service.consume(token, principal(), "oracle-develop"),
        return_exceptions=True,
    )
    assert sum(isinstance(item, OracleMCPError) for item in results) == 1
    assert sum(not isinstance(item, Exception) for item in results) == 1
