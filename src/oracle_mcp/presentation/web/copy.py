"""Human-readable presentation labels; never used to make policy decisions."""

EVENT_LABELS = {
    "auth.web_login": "Portal sign-in",
    "auth.web_logout": "Portal sign-out",
    "auth.oracle_login": "Oracle sign-in check",
    "auth.oauth_authorized": "Application connection",
    "account.link_requested": "Request to add an Oracle account",
    "account.linked": "Oracle account added or updated",
    "account.revoked": "Removal of access to an Oracle account",
    "account.removed": "Oracle account removed from the list",
    "account.session_credential_revoked": "Removal of access to a temporary account",
    "client.label_changed": "Assistant renamed",
    "query.executed": "Data query",
    "query.explained": "Query plan review",
    "comparison.schemas": "Comparison of database structures",
    "comparison.tables": "Comparison of tables across databases",
    "change.prepared": "Preparation of a change request",
    "change.submitted": "Submission of a change for review",
    "change.cancelled": "Request cancellation",
    "approval.approved": "Decision to approve a request",
    "approval.rejected": "Decision to reject a request",
    "change.execution_reserved": "Reservation of a change for execution",
    "change.executed": "Attempt to apply a change",
    "change.estimate": "Estimate of rows that may change",
    "change.reconciled": "Confirmation of a change's outcome",
    "session.web_revoked": "Portal session closure",
    "session.web_revoked_others": "Closure of other portal sessions",
    "session.oauth_revoked": "Removal of an application's access permission",
    "admin.credentials_revoked": "Removal of a person's stored accounts",
    "admin.roles_changed": "Change to a person's permissions",
    "admin.user_disabled": "Blocking of a person's access",
    "admin.user_enabled": "Enabling of a person's access",
    "audit.exported": "Activity record download",
}

ROLE_LABELS = {
    "oracle-user": "Data queries and management of own accounts",
    "oracle-developer": "Development changes and data queries",
    "oracle-production-user": "Production change requests and execution",
    "oracle-approver": "Review and approval of changes",
    "oracle-auditor": "Activity record review",
    "oracle-administrator": "Portal administration",
}

OPERATION_LABELS = {
    "metadata": "View tables and structure",
    "read": "Query data",
    "change_request": "Request changes",
    "INSERT": "Add records",
    "UPDATE": "Update records",
    "DELETE": "Delete records",
    "CREATE": "Create an object",
    "ALTER": "Change a structure",
    "TRUNCATE": "Empty a table",
}

SCOPE_LABELS = {
    "openid": "Identify your account",
    "profile": "Read your account name",
    "oracle:read": "Query the databases you are allowed to use",
    "oracle:change": "Prepare and execute authorized changes",
    "offline_access": "Keep access between sessions",
}

SETTING_LABELS = {
    "environment": "Application environment",
    "auth_provider": "Sign-in service",
    "oracle_driver_mode": "Oracle driver mode",
    "enable_production_execution": "Execution of production changes",
    "allow_persistent_credentials": "Store passwords for future sessions",
    "direct_login_credential_ttl": "Temporary account duration (seconds)",
    "persistent_credential_ttl": "Stored password duration (seconds)",
    "web_session_ttl": "Maximum portal session duration (seconds)",
    "web_session_idle_ttl": "Inactivity before sign-out (seconds)",
    "approval_ttl": "Time available for a change request (seconds)",
    "account_link_ttl": "Account setup link duration (seconds)",
    "max_query_rows": "Maximum rows per query",
    "max_response_bytes": "Maximum response size (bytes)",
    "query_timeout": "Query time limit (seconds)",
    "max_concurrent_per_user": "Concurrent operations per person",
    "throttle_attempts": "Attempts allowed before a pause",
    "throttle_window": "Period during which attempts are counted (seconds)",
    "change_max_affected_rows": "Maximum rows an operation may change",
    "audit_retention_days": "Activity record retention (days)",
}

CREDENTIAL_MODE_LABELS = {
    "personal": "Personal account",
    "shared_readonly": "Shared read-only account",
    "auto": "Automatic account selection",
}

COPY_FALLBACKS = (
    "Recorded activity",
    "Review of tables and structure",
    "Unidentified browser",
    "Unidentified device",
)


def browser_description(user_agent: str | None) -> tuple[str, str]:
    """A display hint only: User-Agent is untrusted and never identifies a principal."""
    agent = user_agent or ""
    browsers = (
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    )
    devices = (
        ("iPad", "iPad"),
        ("iPhone", "iPhone"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Macintosh", "macOS"),
        ("Linux", "Linux"),
    )
    browser = next((name for marker, name in browsers if marker in agent), "Unidentified browser")
    device = next((name for marker, name in devices if marker in agent), "Unidentified device")
    return browser, device
