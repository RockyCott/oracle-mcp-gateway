"""Durable OAuth, browser sessions, credential lifecycle and approval metadata.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-02
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | Sequence[str] | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TZ = sa.DateTime(timezone=True)
EMPTY_JSON = sa.text("'{}'")


def upgrade() -> None:
    op.add_column("users", sa.Column("disabled_at", TZ))
    op.add_column(
        "database_connections",
        sa.Column("descriptor_fingerprint", sa.String(64), server_default="", nullable=False),
    )

    op.drop_constraint("uq_credential_user_connection", "credential_bindings", type_="unique")
    op.add_column("credential_bindings", sa.Column("removed_at", TZ))
    op.add_column(
        "credential_bindings",
        sa.Column("descriptor_fingerprint", sa.String(64), server_default="", nullable=False),
    )
    op.create_index(
        "uq_credential_persisted",
        "credential_bindings",
        ["user_id", "connection_id"],
        unique=True,
        postgresql_where=sa.text("session_id IS NULL AND removed_at IS NULL"),
    )
    op.create_index(
        "uq_credential_session",
        "credential_bindings",
        ["user_id", "connection_id", "session_id"],
        unique=True,
        postgresql_where=sa.text("session_id IS NOT NULL AND removed_at IS NULL"),
    )

    op.add_column("account_link_challenges", sa.Column("session_id", sa.String(255)))
    op.add_column(
        "change_plans",
        sa.Column("connection_version", sa.String(64), server_default="", nullable=False),
    )
    op.add_column("change_plans", sa.Column("max_affected_rows", sa.Integer()))
    op.add_column("change_plans", sa.Column("session_id", sa.String(255)))
    op.add_column(
        "approval_requests",
        sa.Column(
            "independent_required", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
    )

    op.add_column("audit_events", sa.Column("auth_provider", sa.String(24)))
    op.add_column("audit_events", sa.Column("display_name", sa.String(255)))
    op.add_column("audit_events", sa.Column("session_ref", sa.String(16)))
    op.add_column("audit_events", sa.Column("duration_ms", sa.Integer()))
    op.add_column("audit_events", sa.Column("row_count", sa.Integer()))
    op.add_column("audit_events", sa.Column("approval_request_id", sa.Uuid()))
    op.create_index("ix_audit_event_type", "audit_events", ["event_type", "created_at"])

    op.add_column(
        "web_sessions",
        sa.Column("last_seen_at", TZ, server_default=sa.func.now(), nullable=False),
    )
    op.add_column(
        "web_sessions",
        sa.Column("principal", sa.JSON(), server_default=EMPTY_JSON, nullable=False),
    )
    op.add_column("web_sessions", sa.Column("user_agent", sa.String(255)))

    op.create_table(
        "login_transactions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("browser_hash", sa.String(64)),
        sa.Column("encrypted_payload", sa.LargeBinary(), nullable=False),
        sa.Column("payload_key_id", sa.String(64), nullable=False),
        sa.Column("created_at", TZ, server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", TZ, nullable=False),
        sa.Column("consumed_at", TZ),
    )
    op.create_index("ix_login_transaction_expiry", "login_transactions", ["expires_at"])
    op.create_table(
        "throttle_counters",
        sa.Column("key", sa.String(128), primary_key=True),
        sa.Column("window_started_at", TZ, nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
    )

    op.add_column(
        "oauth_grants",
        sa.Column(
            "redirect_uri_explicit", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
    )
    op.add_column("oauth_grants", sa.Column("family_id", sa.Uuid()))
    op.add_column(
        "oauth_grants",
        sa.Column("principal", sa.JSON(), server_default=EMPTY_JSON, nullable=False),
    )
    op.add_column("oauth_tokens", sa.Column("consumed_at", TZ))
    op.add_column("oauth_tokens", sa.Column("last_used_at", TZ))
    op.add_column("oauth_tokens", sa.Column("family_id", sa.Uuid()))
    op.add_column(
        "oauth_tokens",
        sa.Column("principal", sa.JSON(), server_default=EMPTY_JSON, nullable=False),
    )
    op.create_index("ix_oauth_tokens_family_id", "oauth_tokens", ["family_id"])

    # Audit rows are append-only for the application role.
    op.execute(
        """
        CREATE FUNCTION oracle_mcp_audit_append_only() RETURNS trigger AS $$
        BEGIN
          IF TG_OP = 'DELETE'
             AND current_setting('oracle_mcp.audit_retention', true) = 'on' THEN
            RETURN OLD;
          END IF;
          RAISE EXCEPTION 'audit_events is append-only';
        END
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_events_append_only
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION oracle_mcp_audit_append_only()
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_events_no_truncate
        BEFORE TRUNCATE ON audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION oracle_mcp_audit_append_only()
        """
    )


def downgrade() -> None:
    """Reverting discards sessions, transactions and session-bound credentials."""
    op.execute("DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events")
    op.execute("DROP TRIGGER IF EXISTS audit_events_append_only ON audit_events")
    op.execute("DROP FUNCTION IF EXISTS oracle_mcp_audit_append_only()")
    op.drop_index("ix_oauth_tokens_family_id", table_name="oauth_tokens")
    for table, columns in {
        "oauth_tokens": ["principal", "family_id", "last_used_at", "consumed_at"],
        "oauth_grants": ["principal", "family_id", "redirect_uri_explicit"],
        "web_sessions": ["user_agent", "principal", "last_seen_at"],
    }.items():
        for column in columns:
            op.drop_column(table, column)
    op.drop_table("throttle_counters")
    op.drop_table("login_transactions")
    op.drop_index("ix_audit_event_type", table_name="audit_events")
    for column in (
        "approval_request_id",
        "row_count",
        "duration_ms",
        "session_ref",
        "display_name",
        "auth_provider",
    ):
        op.drop_column("audit_events", column)
    op.drop_column("approval_requests", "independent_required")
    for column in ("session_id", "max_affected_rows", "connection_version"):
        op.drop_column("change_plans", column)
    op.drop_column("account_link_challenges", "session_id")
    op.drop_index("uq_credential_session", table_name="credential_bindings")
    op.drop_index("uq_credential_persisted", table_name="credential_bindings")
    op.drop_column("credential_bindings", "descriptor_fingerprint")
    op.drop_column("credential_bindings", "removed_at")
    # Fails deliberately if several bindings per user and target would collide.
    op.create_unique_constraint(
        "uq_credential_user_connection", "credential_bindings", ["user_id", "connection_id"]
    )
    op.drop_column("database_connections", "descriptor_fingerprint")
    op.drop_column("users", "disabled_at")
