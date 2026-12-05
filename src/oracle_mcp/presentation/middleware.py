from __future__ import annotations

import uuid
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from time import monotonic
from urllib.parse import urlsplit

import structlog
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from oracle_mcp.infrastructure.observability import METRICS

logger = structlog.get_logger("oracle_mcp.http")


def allow_form_redirect(request: Request, url: str) -> None:
    """Let this one response's form redirect to a pre-validated OAuth destination."""
    parts = urlsplit(url)
    source = f"{parts.scheme}://{parts.netloc}" if parts.netloc else f"{parts.scheme}:"
    if any(char in source for char in " ;,'\"\r\n"):
        return
    request.state.form_action = source


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, *, production: bool) -> None:
        self.app = app
        self.production = production

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        scope.setdefault("state", {})

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["x-content-type-options"] = "nosniff"
                headers["x-frame-options"] = "DENY"
                # no-referrer would turn the Origin of same-origin form posts into null.
                headers["referrer-policy"] = "same-origin"
                headers["permissions-policy"] = "camera=(), microphone=(), geolocation=()"
                extra = scope["state"].get("form_action")
                form_action = f"'self' {extra}" if extra else "'self'"
                headers["content-security-policy"] = (
                    "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
                    f"form-action {form_action}; object-src 'none'"
                )
                if self.production:
                    headers["strict-transport-security"] = "max-age=31536000; includeSubDomains"
            await send(message)

        await self.app(scope, receive, send_with_headers)


class CorrelationIdMiddleware:
    """Assign a server-side correlation identifier and emit one access log line."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        correlation_id = str(uuid.uuid4())
        scope.setdefault("state", {})["correlation_id"] = correlation_id
        started = monotonic()
        status = 500

        async def send_with_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)["x-correlation-id"] = correlation_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            path = scope.get("path", "")
            if path not in {"/healthz", "/readyz"}:
                METRICS.count("http_requests_total", status=f"{status // 100}xx")
                logger.info(
                    "request",
                    method=scope.get("method"),
                    path=_safe_path(path),
                    status=status,
                    duration_ms=round((monotonic() - started) * 1000),
                    correlation_id=correlation_id,
                )


def _safe_path(path: str) -> str:
    """Single-use link tokens live in the path and must never reach the logs."""
    prefix = "/portal/accounts/link/"
    return f"{prefix}[redacted]" if path.startswith(prefix) else path


class RequestSizeLimitMiddleware:
    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope["headers"]).get(b"content-length", b"0")
        if not declared.isdigit() or int(declared) > self.max_bytes:
            await _reject(413, "REQUEST_TOO_LARGE")(scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    # A chunked body cannot be refused up front: cut it off instead.
                    return {"type": "http.disconnect"}
            return message

        await self.app(scope, limited_receive, send)


class LocalRateLimitMiddleware:
    """Process-local abuse limit; the gateway must still rate limit in production."""

    def __init__(self, app: ASGIApp, *, requests_per_minute: int) -> None:
        self.app = app
        self.limit = requests_per_minute
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if (
            scope["type"] != "http"
            or path in {"/healthz", "/readyz"}
            or path.startswith("/static/")
        ):
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        key = client[0] if client else "unknown"
        now = monotonic()
        self._forget(now)
        bucket = self._requests[key]
        while bucket and bucket[0] < now - 60:
            bucket.popleft()
        if len(bucket) >= self.limit:
            METRICS.count("rate_limited_total")
            await _reject(429, "RATE_LIMIT_EXCEEDED", {"Retry-After": "60"})(scope, receive, send)
            return
        bucket.append(now)
        await self.app(scope, receive, send)

    def _forget(self, now: float) -> None:
        if len(self._requests) < 10_000:
            return
        for key in [key for key, seen in self._requests.items() if not seen or seen[-1] < now - 60]:
            del self._requests[key]


def _reject(status: int, code: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(
        {"status": "error", "code": code, "retryable": status == 429},
        status_code=status,
        headers=headers,
    )


async def add_no_store(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    if not request.url.path.startswith(("/static/", "/mcp", "/.well-known/")):
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response
