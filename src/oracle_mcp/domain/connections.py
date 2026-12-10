from __future__ import annotations

import hashlib
import json
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

DEFAULT_QUERY_ROWS = 5_000
MAX_QUERY_ROWS = 10_000


class Environment(StrEnum):
    DEVELOP = "develop"
    PRODUCTION = "production"


class DriverMode(StrEnum):
    THIN = "thin"
    THICK = "thick"


class CredentialStrategy(StrEnum):
    PERSONAL = "personal"
    PERSONAL_OR_SHARED_READONLY = "personal_or_shared_readonly"


class DatabaseConnection(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z][a-z0-9-]{2,62}$")
    display_name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    environment: Environment
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=1521, ge=1, le=65535)
    service_name: str | None = Field(default=None, max_length=128)
    sid: str | None = Field(default=None, max_length=128)
    driver_mode: DriverMode = DriverMode.THIN
    credential_strategy: CredentialStrategy
    enabled: bool = True
    authentication_enabled: bool = False
    tls: bool = False
    wallet_location: str | None = Field(default=None, max_length=512)
    ssl_server_cert_dn: str | None = Field(default=None, max_length=512)
    allowed_schemas: list[str] = Field(default_factory=list)
    restricted_objects: list[str] = Field(default_factory=list)
    allowed_operations: set[str] = Field(default_factory=lambda: {"metadata", "read"})
    query_timeout_seconds: int = Field(default=20, ge=1, le=300)
    connection_timeout_seconds: int = Field(default=10, ge=1, le=120)
    max_rows: int = Field(default=DEFAULT_QUERY_ROWS, ge=1, le=MAX_QUERY_ROWS)
    max_response_bytes: int = Field(default=1_048_576, ge=1024)
    max_concurrency: int = Field(default=4, ge=1, le=100)
    approval_required: bool = False
    sensitivity: str = Field(default="internal", max_length=40)

    @model_validator(mode="after")
    def require_one_oracle_service_identifier(self) -> DatabaseConnection:
        if bool(self.service_name) == bool(self.sid):
            raise ValueError("exactly one of service_name or sid is required")
        if self.environment is Environment.PRODUCTION and not self.approval_required:
            raise ValueError("production connections must require approval")
        if self.authentication_enabled and self.environment is Environment.PRODUCTION:
            raise ValueError("production connections cannot be Oracle login authorities")
        if self.wallet_location and not self.tls:
            raise ValueError("wallet_location requires tls: true")
        unknown = self.allowed_operations - {"metadata", "read", "change_request"}
        if unknown:
            raise ValueError(f"unknown allowed_operations: {', '.join(sorted(unknown))}")
        return self

    @property
    def descriptor_fingerprint(self) -> str:
        """Identity of the physical target; a change quarantines stored credentials."""
        payload = {
            "host": self.host.lower(),
            "port": self.port,
            "service_name": (self.service_name or "").lower(),
            "sid": (self.sid or "").lower(),
            "tls": self.tls,
            "ssl_server_cert_dn": self.ssl_server_cert_dn,
            "environment": self.environment.value,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()

    @property
    def configuration_fingerprint(self) -> str:
        """Identity of the full policy; approvals are bound to it."""
        payload = self.model_dump(mode="json")
        payload["allowed_operations"] = sorted(payload["allowed_operations"])
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()

    def safe_summary(self) -> dict[str, object]:
        return {
            "connection_id": self.id,
            "display_name": self.display_name,
            "description": self.description,
            "environment": self.environment.value,
            "enabled": self.enabled,
            "authentication_enabled": self.authentication_enabled,
            "supported_operation_categories": sorted(self.allowed_operations),
            "approval_required": self.approval_required,
            "sensitivity": self.sensitivity,
            "credential_strategy": self.credential_strategy.value,
            "allowed_schemas": sorted(schema.upper() for schema in self.allowed_schemas),
        }
