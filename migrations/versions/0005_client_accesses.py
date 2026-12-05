"""Group observed MCP use by user, verified OAuth client and registered target.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-03
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | Sequence[str] | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "client_accesses",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("client_id", sa.String(255), nullable=False),
        sa.Column(
            "connection_id", sa.Uuid(), sa.ForeignKey("database_connections.id"), nullable=False
        ),
        sa.Column("label", sa.String(80)),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("user_id", "client_id", "connection_id", name="uq_client_access"),
    )
    op.create_index("ix_client_accesses_user_id", "client_accesses", ["user_id"])


def downgrade() -> None:
    # Only observed activity and display labels are lost; grants and credentials stay intact.
    op.drop_table("client_accesses")
