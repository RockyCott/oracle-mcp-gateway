from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum


class ChallengeStatus(StrEnum):
    PENDING = "pending"
    CONSUMED = "consumed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class AccountLinkChallenge:
    challenge_id: str
    token_hash: str
    principal_key: tuple[str, str]
    connection_id: str
    session_id: str | None
    status: ChallengeStatus
    expires_at: datetime
    created_at: datetime
    consumed_at: datetime | None = None

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(UTC)) >= self.expires_at

    def consume(self, now: datetime | None = None) -> AccountLinkChallenge:
        instant = now or datetime.now(UTC)
        return replace(self, status=ChallengeStatus.CONSUMED, consumed_at=instant)

    def cancel(self) -> AccountLinkChallenge:
        return replace(self, status=ChallengeStatus.CANCELLED)
