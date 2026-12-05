from datetime import UTC, datetime, timedelta

import pytest

from oracle_mcp.domain.approvals import Approval, ApprovalState
from oracle_mcp.domain.errors import OracleMCPError


def pending() -> Approval:
    return Approval(
        request_id="request-1",
        requester_identity=("issuer", "requester"),
        state=ApprovalState.PENDING_APPROVAL,
        fingerprint="abc123",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )


def test_requester_cannot_self_approve() -> None:
    with pytest.raises(OracleMCPError) as error:
        pending().transition(ApprovalState.APPROVED, actor_identity=("issuer", "requester"))
    assert error.value.code == "OPERATION_FORBIDDEN"


def test_approved_operation_requires_exact_fingerprint() -> None:
    approved = pending().transition(ApprovalState.APPROVED, actor_identity=("issuer", "approver"))
    with pytest.raises(OracleMCPError) as error:
        approved.transition(
            ApprovalState.EXECUTING,
            actor_identity=("issuer", "requester"),
            presented_fingerprint="changed",
        )
    assert error.value.code == "EXECUTION_CONFLICT"


def test_terminal_approval_cannot_be_reused() -> None:
    approved = pending().transition(ApprovalState.APPROVED, actor_identity=("issuer", "approver"))
    executing = approved.transition(
        ApprovalState.EXECUTING,
        actor_identity=("issuer", "requester"),
        presented_fingerprint="abc123",
    )
    executed = executing.transition(ApprovalState.EXECUTED, actor_identity=("issuer", "requester"))
    with pytest.raises(OracleMCPError):
        executed.transition(
            ApprovalState.EXECUTING,
            actor_identity=("issuer", "requester"),
            presented_fingerprint="abc123",
        )


def test_expired_approval_fails_closed() -> None:
    approval = pending()
    with pytest.raises(OracleMCPError) as error:
        approval.transition(
            ApprovalState.APPROVED,
            actor_identity=("issuer", "approver"),
            now=approval.expires_at,
        )
    assert error.value.code == "APPROVAL_EXPIRED"
