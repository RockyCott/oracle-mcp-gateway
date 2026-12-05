from __future__ import annotations

from enum import StrEnum

from oracle_mcp.domain.connections import DatabaseConnection, Environment
from oracle_mcp.domain.errors import AuthorizationError
from oracle_mcp.domain.identity import Principal

READ_SCOPE = "oracle:read"
CHANGE_SCOPE = "oracle:change"
SUPPORTED_SCOPES = ("openid", READ_SCOPE, CHANGE_SCOPE)


class Capability(StrEnum):
    METADATA_READ = "metadata_read"
    DATA_READ = "data_read"
    CHANGE_REQUEST = "change_request"
    CHANGE_APPROVE = "change_approve"
    CHANGE_EXECUTE = "change_execute"
    CONNECTION_MANAGE = "connection_manage"
    ACCOUNT_MANAGE = "account_manage"
    USER_MANAGE = "user_manage"
    AUDIT_READ = "audit_read"
    POLICY_MANAGE = "policy_manage"


ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "oracle-user": frozenset(
        {"oracle:develop:read", "oracle:production:read", "oracle:accounts:manage"}
    ),
    "oracle-developer": frozenset(
        {
            "oracle:develop:read",
            "oracle:develop:write",
            "oracle:production:read",
            "oracle:accounts:manage",
        }
    ),
    "oracle-production-user": frozenset(
        {
            "oracle:production:read",
            "oracle:production:request",
            "oracle:production:execute",
            "oracle:accounts:manage",
        }
    ),
    "oracle-approver": frozenset({"oracle:production:approve"}),
    "oracle-auditor": frozenset({"oracle:audit:read"}),
    "oracle-administrator": frozenset(
        {
            "oracle:connections:manage",
            "oracle:users:manage",
            "oracle:accounts:manage",
            "oracle:audit:read",
            "oracle:policies:manage",
        }
    ),
}

ASSIGNABLE_ROLES = tuple(ROLE_PERMISSIONS)

_REQUIRED_OAUTH_SCOPE: dict[Capability, str] = {
    Capability.CHANGE_REQUEST: CHANGE_SCOPE,
    Capability.CHANGE_EXECUTE: CHANGE_SCOPE,
}

# Human and administrative decisions never travel over an MCP bearer token.
_BROWSER_ONLY = frozenset(
    {
        Capability.CHANGE_APPROVE,
        Capability.CONNECTION_MANAGE,
        Capability.USER_MANAGE,
        Capability.AUDIT_READ,
        Capability.POLICY_MANAGE,
    }
)


class AuthorizationService:
    """Intersection of roles, OAuth scopes, and connection policy.

    Roles grant permissions. A bearer token's scopes can only narrow that grant,
    never extend it, so a token without application roles is authorized for nothing.
    """

    def permissions(self, identity: Principal) -> frozenset[str]:
        granted: set[str] = set()
        for role in identity.roles:
            granted.update(ROLE_PERMISSIONS.get(role, ()))
        return frozenset(granted)

    def allows(
        self, identity: Principal, capability: Capability, environment: Environment | None = None
    ) -> bool:
        if identity.scope_limited:
            if capability in _BROWSER_ONLY:
                return False
            if _REQUIRED_OAUTH_SCOPE.get(capability, READ_SCOPE) not in identity.scopes:
                return False
        return bool(self._required(environment, capability) & self.permissions(identity))

    def can_discover(self, identity: Principal, connection: DatabaseConnection) -> bool:
        return self.allows(identity, Capability.METADATA_READ, connection.environment)

    def require(
        self,
        identity: Principal,
        connection: DatabaseConnection,
        capability: Capability,
    ) -> None:
        if not self.allows(identity, capability, connection.environment):
            raise AuthorizationError(
                "INSUFFICIENT_SCOPE",
                "The authenticated identity lacks permission for this operation.",
                connection_id=connection.id,
                capability=capability.value,
            )
        operation_category = {
            Capability.METADATA_READ: "metadata",
            Capability.DATA_READ: "read",
            Capability.CHANGE_REQUEST: "change_request",
            Capability.CHANGE_EXECUTE: "change_request",
        }.get(capability)
        if operation_category and operation_category not in connection.allowed_operations:
            raise AuthorizationError(
                "OPERATION_FORBIDDEN",
                "The connection policy disables this operation category.",
                connection_id=connection.id,
                capability=capability.value,
            )

    def require_global(self, identity: Principal, capability: Capability) -> None:
        if not self.allows(identity, capability):
            raise AuthorizationError(
                "INSUFFICIENT_SCOPE",
                "The authenticated identity lacks permission for this operation.",
                capability=capability.value,
            )

    @staticmethod
    def _required(environment: Environment | None, capability: Capability) -> frozenset[str]:
        prefix = "develop" if environment is Environment.DEVELOP else "production"
        if capability in {Capability.METADATA_READ, Capability.DATA_READ}:
            return frozenset({f"oracle:{prefix}:read"})
        if capability is Capability.CHANGE_REQUEST:
            return frozenset(
                {"oracle:develop:write"}
                if environment is Environment.DEVELOP
                else {"oracle:production:request"}
            )
        if capability is Capability.CHANGE_EXECUTE:
            return frozenset(
                {"oracle:develop:write"}
                if environment is Environment.DEVELOP
                else {"oracle:production:execute"}
            )
        mapping = {
            Capability.CHANGE_APPROVE: "oracle:production:approve",
            Capability.CONNECTION_MANAGE: "oracle:connections:manage",
            Capability.ACCOUNT_MANAGE: "oracle:accounts:manage",
            Capability.USER_MANAGE: "oracle:users:manage",
            Capability.AUDIT_READ: "oracle:audit:read",
            Capability.POLICY_MANAGE: "oracle:policies:manage",
        }
        return frozenset({mapping[capability]})
