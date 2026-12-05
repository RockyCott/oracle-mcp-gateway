"""Reject ambiguous preliminary development connection identifiers.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-02
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Two preliminary targets cannot be merged without an operator deciding
    # how their credentials, policies, approvals, and audit history map. Fail
    # before changing state; docs/architecture/system.md contains the runbook.
    op.execute(
        """
        DO $$
        BEGIN
          IF EXISTS (
            SELECT 1
            FROM database_connections
            WHERE connection_id IN ('oracle-develop-01', 'oracle-develop-02')
          ) THEN
            RAISE EXCEPTION USING
              ERRCODE = '23514',
              MESSAGE = 'legacy Oracle development connection identifiers require '
                        'explicit operator migration',
              HINT = 'Follow docs/architecture/system.md; do not merge credential '
                     'bindings automatically.';
          END IF;
        END
        $$
        """
    )


def downgrade() -> None:
    # No data or schema was changed.
    pass
