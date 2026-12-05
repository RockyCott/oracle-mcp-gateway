from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class OracleMCPError(Exception):
    code: str
    message: str
    status_code: int = 400
    retryable: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        return self.message


class AuthorizationError(OracleMCPError):
    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(code, message, 403, False, details)


class ValidationError(OracleMCPError):
    def __init__(self, message: str, **details: Any) -> None:
        super().__init__("SQL_VALIDATION_FAILED", message, 400, False, details)
