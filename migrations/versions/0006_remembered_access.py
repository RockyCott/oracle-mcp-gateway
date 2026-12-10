"""Allow browser and assistant access without a fixed end date.

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("web_sessions", "expires_at", nullable=True)
    op.add_column("oauth_grants", sa.Column("refresh_ttl_seconds", sa.Integer()))


def downgrade() -> None:
    op.execute("UPDATE web_sessions SET expires_at = now() WHERE expires_at IS NULL")
    op.execute(
        "UPDATE oauth_tokens SET expires_at = now() "
        "WHERE token_type = 'refresh' AND expires_at IS NULL"
    )
    op.drop_column("oauth_grants", "refresh_ttl_seconds")
    op.alter_column("web_sessions", "expires_at", nullable=False)
