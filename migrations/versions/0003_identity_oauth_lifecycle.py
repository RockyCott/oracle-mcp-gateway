"""Add provider-neutral identity and OAuth lifecycle persistence.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-02
"""

from collections.abc import Sequence

from alembic import op

from migrations.snapshot_0003 import STATEMENTS

revision: str = "0003"
down_revision: str | Sequence[str] | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


NEW_TABLES = (
    "user_preferences",
    "oauth_tokens",
    "oauth_grants",
    "oauth_clients",
    "role_assignments",
    "auth_identities",
)


def upgrade() -> None:
    # 0001 historically used metadata.create_all. IF NOT EXISTS keeps fresh
    # installs and upgrades from that snapshot safe while adding columns to an
    # already deployed schema explicitly.
    op.execute(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS provider VARCHAR(24) "
        "NOT NULL DEFAULT 'keycloak'"
    )
    op.execute(
        "ALTER TABLE credential_bindings ADD COLUMN IF NOT EXISTS "
        "persistence_mode VARCHAR(16) NOT NULL DEFAULT 'persisted'"
    )
    op.execute("ALTER TABLE credential_bindings ADD COLUMN IF NOT EXISTS session_id VARCHAR(255)")
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    for name in NEW_TABLES:
        op.execute(f"DROP TABLE IF EXISTS {name}")
    op.execute("ALTER TABLE credential_bindings DROP COLUMN IF EXISTS session_id")
    op.execute("ALTER TABLE credential_bindings DROP COLUMN IF EXISTS persistence_mode")
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS provider")
