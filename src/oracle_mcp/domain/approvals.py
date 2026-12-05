from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum

from oracle_mcp.domain.errors import OracleMCPError


class ApprovalState(StrEnum):
    DRAFT = "draft"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    EXECUTING = "executing"
    EXECUTED = "executed"
    FAILED = "failed"
    EXECUTION_UNKNOWN = "execution_unknown"


_TRANSITIONS: dict[ApprovalState, frozenset[ApprovalState]] = {
    ApprovalState.DRAFT: frozenset(
        {ApprovalState.PENDING_APPROVAL, ApprovalState.CANCELLED, ApprovalState.EXPIRED}
    ),
    ApprovalState.PENDING_APPROVAL: frozenset(
        {
            ApprovalState.APPROVED,
            ApprovalState.REJECTED,
            ApprovalState.CANCELLED,
            ApprovalState.EXPIRED,
        }
    ),
    ApprovalState.APPROVED: frozenset(
        {ApprovalState.EXECUTING, ApprovalState.CANCELLED, ApprovalState.EXPIRED}
    ),
    ApprovalState.EXECUTING: frozenset(
        {
            ApprovalState.EXECUTED,
            ApprovalState.FAILED,
            ApprovalState.EXECUTION_UNKNOWN,
        }
    ),
    ApprovalState.REJECTED: frozenset(),
    ApprovalState.EXPIRED: frozenset(),
    ApprovalState.CANCELLED: frozenset(),
    ApprovalState.EXECUTED: frozenset(),
    ApprovalState.FAILED: frozenset(),
    # Only the administrative reconciliation workflow leaves the unknown state.
    ApprovalState.EXECUTION_UNKNOWN: frozenset({ApprovalState.EXECUTED, ApprovalState.FAILED}),
}


@dataclass(frozen=True, slots=True)
class Approval:
    request_id: str
    requester_identity: tuple[str, str]
    state: ApprovalState
    fingerprint: str
    expires_at: datetime
    approver_identity: tuple[str, str] | None = None

    def transition(
        self,
        new_state: ApprovalState,
        *,
        actor_identity: tuple[str, str],
        now: datetime | None = None,
        presented_fingerprint: str | None = None,
        allow_self_decision: bool = False,
    ) -> Approval:
        """Apply one state transition.

        ``allow_self_decision`` exists only for connections whose policy does not
        require independent approval; production connections can never use it.
        """
        now = now or datetime.now(UTC)
        if self.state in {ApprovalState.PENDING_APPROVAL, ApprovalState.APPROVED} and (
            now >= self.expires_at
        ):
            if new_state is ApprovalState.EXPIRED:
                return replace(self, state=ApprovalState.EXPIRED)
            raise OracleMCPError("APPROVAL_EXPIRED", "The approval request has expired.", 409)
        if new_state not in _TRANSITIONS[self.state]:
            raise OracleMCPError(
                "EXECUTION_CONFLICT",
                f"Transition from {self.state} to {new_state} is not allowed.",
                409,
            )
        if new_state in {ApprovalState.APPROVED, ApprovalState.REJECTED}:
            if actor_identity == self.requester_identity and not allow_self_decision:
                raise OracleMCPError(
                    "OPERATION_FORBIDDEN", "Requesters cannot decide their own approvals.", 403
                )
            return replace(self, state=new_state, approver_identity=actor_identity)
        if new_state is ApprovalState.EXECUTING:
            if presented_fingerprint != self.fingerprint:
                raise OracleMCPError(
                    "EXECUTION_CONFLICT", "The approved operation fingerprint changed.", 409
                )
            if actor_identity != self.requester_identity:
                raise OracleMCPError(
                    "OPERATION_FORBIDDEN", "Only the requester may execute this approval.", 403
                )
        if new_state is ApprovalState.CANCELLED and actor_identity != self.requester_identity:
            raise OracleMCPError(
                "OPERATION_FORBIDDEN", "Only the requester may cancel this request.", 403
            )
        return replace(self, state=new_state)
