from oracle_mcp.infrastructure.postgres.models import Base


def test_identity_and_oauth_tables_are_in_normalized_metadata() -> None:
    expected = {
        "users",
        "auth_identities",
        "role_assignments",
        "oauth_clients",
        "oauth_grants",
        "oauth_tokens",
        "credential_bindings",
        "user_preferences",
        "audit_events",
    }
    assert expected.issubset(Base.metadata.tables)
    credential_columns = Base.metadata.tables["credential_bindings"].c
    assert "persistence_mode" in credential_columns
    assert "session_id" in credential_columns
