"""Frozen DDL of the schema at revisions 0001-0003.

Historical revisions originally called ``metadata.create_all``, so their result
changed whenever a model changed. This snapshot makes them deterministic; new
schema changes belong in new revisions and never here.
"""

STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS audit_events (
          issuer VARCHAR(512),
          subject VARCHAR(255),
          connection_public_id VARCHAR(63),
          environment VARCHAR(20),
          credential_mode VARCHAR(24),
          event_type VARCHAR(64) NOT NULL,
          operation VARCHAR(24),
          fingerprint VARCHAR(64),
          outcome VARCHAR(32) NOT NULL,
          correlation_id UUID NOT NULL,
          details JSON NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          id UUID NOT NULL,
          PRIMARY KEY (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_audit_correlation ON audit_events (correlation_id)",
    "CREATE INDEX IF NOT EXISTS ix_audit_created ON audit_events (created_at)",
    "CREATE INDEX IF NOT EXISTS ix_audit_identity ON audit_events (issuer, subject)",
    """
    CREATE TABLE IF NOT EXISTS database_connections (
          connection_id VARCHAR(63) NOT NULL,
          display_name VARCHAR(120) NOT NULL,
          description VARCHAR(500) NOT NULL,
          environment VARCHAR(20) NOT NULL,
          encrypted_config BYTEA NOT NULL,
          config_key_id VARCHAR(64) NOT NULL,
          enabled BOOLEAN NOT NULL,
          version INTEGER NOT NULL,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          UNIQUE (connection_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS oauth_clients (
          client_id VARCHAR(255) NOT NULL,
          client_metadata JSON NOT NULL,
          client_secret_hash VARCHAR(128),
          disabled_at TIMESTAMP WITH TIME ZONE,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (client_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS operation_policies (
          name VARCHAR(100) NOT NULL,
          version INTEGER NOT NULL,
          policy JSON NOT NULL,
          active BOOLEAN NOT NULL,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
          issuer VARCHAR(512) NOT NULL,
          subject VARCHAR(255) NOT NULL,
          provider VARCHAR(24) NOT NULL,
          display_name VARCHAR(255),
          last_seen_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          CONSTRAINT uq_users_identity UNIQUE (issuer, subject)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS account_link_challenges (
          user_id UUID NOT NULL,
          connection_id UUID NOT NULL,
          token_hash VARCHAR(64) NOT NULL,
          status VARCHAR(24) NOT NULL,
          expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
          consumed_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(user_id) REFERENCES users (id),
          FOREIGN KEY(connection_id) REFERENCES database_connections (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_link_challenge_expiry ON account_link_challenges (expires_at)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_link_challenge_hash ON account_link_challenges (token_hash)",
    """
    CREATE TABLE IF NOT EXISTS auth_identities (
          user_id UUID NOT NULL,
          provider VARCHAR(24) NOT NULL,
          authority VARCHAR(512) NOT NULL,
          external_subject VARCHAR(255) NOT NULL,
          display_name VARCHAR(255),
          authenticated_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          CONSTRAINT uq_auth_identity_external UNIQUE (provider, authority, external_subject),
          FOREIGN KEY(user_id) REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_auth_identities_user_id ON auth_identities (user_id)",
    """
    CREATE TABLE IF NOT EXISTS connection_policies (
          connection_id UUID NOT NULL,
          version INTEGER NOT NULL,
          policy JSON NOT NULL,
          active BOOLEAN NOT NULL,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(connection_id) REFERENCES database_connections (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_connection_policies_connection_id ON connection_policies (connection_id)",
    """
    CREATE TABLE IF NOT EXISTS credential_bindings (
          user_id UUID NOT NULL,
          connection_id UUID NOT NULL,
          oracle_username VARCHAR(128) NOT NULL,
          encrypted_password BYTEA NOT NULL,
          encryption_key_id VARCHAR(64) NOT NULL,
          credential_version INTEGER NOT NULL,
          persistence_mode VARCHAR(16) NOT NULL,
          session_id VARCHAR(255),
          status VARCHAR(24) NOT NULL,
          validated_at TIMESTAMP WITH TIME ZONE,
          last_used_at TIMESTAMP WITH TIME ZONE,
          expires_at TIMESTAMP WITH TIME ZONE,
          revoked_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          CONSTRAINT uq_credential_user_connection UNIQUE (user_id, connection_id),
          FOREIGN KEY(user_id) REFERENCES users (id),
          FOREIGN KEY(connection_id) REFERENCES database_connections (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_credential_bindings_session_id ON credential_bindings (session_id)",
    "CREATE INDEX IF NOT EXISTS ix_credential_status ON credential_bindings (status)",
    """
    CREATE TABLE IF NOT EXISTS oauth_grants (
          client_id VARCHAR(255) NOT NULL,
          user_id UUID NOT NULL,
          code_hash VARCHAR(64) NOT NULL,
          redirect_uri VARCHAR(2048) NOT NULL,
          code_challenge VARCHAR(128) NOT NULL,
          scopes JSON NOT NULL,
          resource VARCHAR(2048),
          expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
          consumed_at TIMESTAMP WITH TIME ZONE,
          revoked_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(client_id) REFERENCES oauth_clients (client_id),
          FOREIGN KEY(user_id) REFERENCES users (id)
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_oauth_grant_code_hash ON oauth_grants (code_hash)",
    "CREATE INDEX IF NOT EXISTS ix_oauth_grants_user_id ON oauth_grants (user_id)",
    """
    CREATE TABLE IF NOT EXISTS oauth_tokens (
          client_id VARCHAR(255) NOT NULL,
          user_id UUID NOT NULL,
          token_hash VARCHAR(64) NOT NULL,
          token_type VARCHAR(16) NOT NULL,
          scopes JSON NOT NULL,
          resource VARCHAR(2048),
          related_token_hash VARCHAR(64),
          expires_at TIMESTAMP WITH TIME ZONE,
          revoked_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(client_id) REFERENCES oauth_clients (client_id),
          FOREIGN KEY(user_id) REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_oauth_token_expiry ON oauth_tokens (expires_at)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_oauth_token_hash ON oauth_tokens (token_hash)",
    "CREATE INDEX IF NOT EXISTS ix_oauth_tokens_user_id ON oauth_tokens (user_id)",
    """
    CREATE TABLE IF NOT EXISTS role_assignments (
          user_id UUID NOT NULL,
          role VARCHAR(64) NOT NULL,
          granted_by UUID,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          CONSTRAINT uq_user_role UNIQUE (user_id, role),
          FOREIGN KEY(user_id) REFERENCES users (id),
          FOREIGN KEY(granted_by) REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_role_assignments_user_id ON role_assignments (user_id)",
    """
    CREATE TABLE IF NOT EXISTS user_preferences (
          user_id UUID NOT NULL,
          name VARCHAR(100) NOT NULL,
          value JSON NOT NULL,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          CONSTRAINT uq_user_preference UNIQUE (user_id, name),
          FOREIGN KEY(user_id) REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_user_preferences_user_id ON user_preferences (user_id)",
    """
    CREATE TABLE IF NOT EXISTS web_sessions (
          user_id UUID NOT NULL,
          token_hash VARCHAR(64) NOT NULL,
          csrf_hash VARCHAR(64) NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
          revoked_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(user_id) REFERENCES users (id),
          UNIQUE (token_hash)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_web_session_expiry ON web_sessions (expires_at)",
    """
    CREATE TABLE IF NOT EXISTS change_plans (
          requester_id UUID NOT NULL,
          connection_id UUID NOT NULL,
          credential_binding_id UUID NOT NULL,
          credential_version INTEGER NOT NULL,
          sql_text TEXT NOT NULL,
          bind_parameters JSON NOT NULL,
          operation VARCHAR(24) NOT NULL,
          target_objects JSON NOT NULL,
          justification TEXT NOT NULL,
          impact_analysis JSON NOT NULL,
          risk_level VARCHAR(24) NOT NULL,
          policy_version VARCHAR(64) NOT NULL,
          fingerprint VARCHAR(64) NOT NULL,
          invalidated_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(requester_id) REFERENCES users (id),
          FOREIGN KEY(connection_id) REFERENCES database_connections (id),
          FOREIGN KEY(credential_binding_id) REFERENCES credential_bindings (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_change_plans_fingerprint ON change_plans (fingerprint)",
    """
    CREATE TABLE IF NOT EXISTS approval_requests (
          change_plan_id UUID NOT NULL,
          requester_id UUID NOT NULL,
          state VARCHAR(32) NOT NULL,
          fingerprint VARCHAR(64) NOT NULL,
          expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
          reserved_at TIMESTAMP WITH TIME ZONE,
          completed_at TIMESTAMP WITH TIME ZONE,
          id UUID NOT NULL,
          created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(change_plan_id) REFERENCES change_plans (id),
          FOREIGN KEY(requester_id) REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_approval_state_expiry ON approval_requests (state, expires_at)",
    """
    CREATE TABLE IF NOT EXISTS approval_decisions (
          approval_request_id UUID NOT NULL,
          approver_id UUID NOT NULL,
          decision VARCHAR(16) NOT NULL,
          reason TEXT,
          decided_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          id UUID NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(approval_request_id) REFERENCES approval_requests (id),
          FOREIGN KEY(approver_id) REFERENCES users (id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_approval_decisions_approval_request_id ON approval_decisions (approval_request_id)",
    """
    CREATE TABLE IF NOT EXISTS execution_attempts (
          approval_request_id UUID NOT NULL,
          status VARCHAR(32) NOT NULL,
          correlation_id UUID NOT NULL,
          started_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
          completed_at TIMESTAMP WITH TIME ZONE,
          affected_rows INTEGER,
          sanitized_error VARCHAR(500),
          id UUID NOT NULL,
          PRIMARY KEY (id),
          FOREIGN KEY(approval_request_id) REFERENCES approval_requests (id),
          UNIQUE (correlation_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_execution_attempts_approval_request_id ON execution_attempts (approval_request_id)",
)

TABLES = (
    "user_preferences",
    "oauth_tokens",
    "oauth_grants",
    "oauth_clients",
    "web_sessions",
    "audit_events",
    "execution_attempts",
    "approval_decisions",
    "approval_requests",
    "change_plans",
    "operation_policies",
    "connection_policies",
    "account_link_challenges",
    "credential_bindings",
    "database_connections",
    "role_assignments",
    "auth_identities",
    "users",
)
