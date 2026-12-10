from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from oracle_mcp.application.authorization import Capability
from oracle_mcp.application.identity_service import ResolvedIdentity
from oracle_mcp.application.session_service import BrowserSession
from oracle_mcp.container import Container
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import Principal
from oracle_mcp.infrastructure.auth import LocalTokenVerifier
from oracle_mcp.presentation.web.copy import (
    CREDENTIAL_MODE_LABELS,
    EVENT_LABELS,
    OPERATION_LABELS,
    ROLE_LABELS,
    SCOPE_LABELS,
    SETTING_LABELS,
    browser_description,
)

WEB_ROOT = Path(__file__).parent
LANGUAGES = ("en",)
_BROWSER_COOKIE_MAX_AGE = 400 * 86_400


class LoginRequired(Exception):
    """Raised by portal pages without an authenticated browser session."""


@lru_cache
def catalog(language: str) -> dict[str, str]:
    data: dict[str, str] = json.loads(
        (WEB_ROOT / "locales" / f"{language}.json").read_text(encoding="utf-8")
    )
    return data


def translate(language: str, message: str, **values: Any) -> str:
    """Map stable error text and portal labels to English."""
    text = catalog(language).get(message, message)
    return text.format(**values) if values else text


@dataclass(frozen=True, slots=True)
class PortalUser:
    session: BrowserSession
    identity: ResolvedIdentity

    @property
    def principal(self) -> Principal:
        return self.identity.principal


class WebContext:
    """Rendering, cookies, CSRF and session helpers shared by every web route."""

    def __init__(
        self, container: Container, *, local_auth: LocalTokenVerifier | None = None
    ) -> None:
        self.container = container
        self.settings = container.settings
        self.local_auth = local_auth
        prefix = "__Host-" if self.settings.secure_cookies else ""
        self.session_cookie = f"{prefix}oracle_mcp_session"
        self.login_cookie = f"{prefix}oracle_mcp_login"
        self._origin = _origin(self.settings.base_url)
        self._templates = Environment(
            loader=FileSystemLoader(WEB_ROOT / "templates"),
            autoescape=select_autoescape(default=True),
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self._templates.filters["when"] = lambda value: (
            value.strftime("%Y-%m-%d %H:%M UTC") if value else "—"
        )

    # --- Rendering ---------------------------------------------------------------------

    def language(self, request: Request) -> str:
        chosen = request.cookies.get("oracle_mcp_lang", "")
        return chosen if chosen in LANGUAGES else self.settings.default_language

    def render(
        self,
        request: Request,
        template: str,
        *,
        user: PortalUser | None = None,
        status_code: int = 200,
        **values: Any,
    ) -> HTMLResponse:
        language = self.language(request)
        authorization = self.container.authorization

        def can(capability: str) -> bool:
            return user is not None and authorization.allows(user.principal, Capability(capability))

        def event_label(name: str) -> str:
            fallback = (
                "Review of tables and structure"
                if name.startswith("metadata.")
                else "Recorded activity"
            )
            return translate(language, EVENT_LABELS.get(name, fallback))

        def label(labels: dict[str, str], name: str) -> str:
            return translate(language, labels.get(name, name))

        html = self._templates.get_template(template).render(
            t=lambda message, **kw: translate(language, message, **kw),
            lang=language,
            path=request.url.path,
            user=user,
            csrf=user.session.csrf if user else "",
            can=can,
            event_label=event_label,
            browser_description=browser_description,
            role_label=lambda name: label(ROLE_LABELS, name),
            operation_label=lambda name: label(OPERATION_LABELS, name),
            scope_label=lambda name: label(SCOPE_LABELS, name),
            setting_label=lambda name: label(SETTING_LABELS, name),
            credential_mode_label=lambda name: label(CREDENTIAL_MODE_LABELS, name),
            provider=self.settings.auth_provider.value,
            deployment_environment=self.settings.environment,
            base_url=self.settings.base_url,
            notice=request.query_params.get("notice", ""),
            notices=NOTICES,
            **values,
        )
        response = HTMLResponse(html, status_code=status_code)
        if user is not None and user.session.expires_at is None and request.method == "GET":
            token = request.cookies.get(self.session_cookie)
            if token is not None:
                self.set_session(response, token)
        return response

    def error(
        self, request: Request, exc: OracleMCPError, user: PortalUser | None = None
    ) -> HTMLResponse:
        return self.render(
            request,
            "error.html",
            user=user,
            status_code=exc.status_code,
            code=exc.code,
            message=ERROR_MESSAGES.get(
                exc.code,
                "We could not complete this step. Check the status before trying again.",
            ),
            detail=exc.message if exc.code in {"SQL_VALIDATION_FAILED"} else "",
            correlation_id=getattr(request.state, "correlation_id", ""),
        )

    # --- Sessions and CSRF ---------------------------------------------------------------

    async def optional_user(self, request: Request) -> PortalUser | None:
        session = await self.container.web_sessions.load(request.cookies.get(self.session_cookie))
        if session is None:
            return None
        if self.local_auth is not None and not self.local_auth.valid_browser_session(
            session.principal
        ):
            await self.container.web_sessions.revoke(session.user_id, session.id)
            return None
        try:
            identity = await self.container.identities.resolve(session.principal)
        except OracleMCPError:
            await self.container.web_sessions.revoke_all(session.user_id)
            return None
        return PortalUser(session, identity)

    async def require_user(self, request: Request) -> PortalUser:
        user = await self.optional_user(request)
        if user is None:
            raise LoginRequired
        request.state.portal_user = user
        return user

    async def require_post(self, request: Request) -> PortalUser:
        """Authenticated state change: same origin plus a session-bound CSRF token."""
        self.require_same_origin(request)
        user = await self.require_user(request)
        form = await request.form()
        presented = form.get("csrf")
        if not isinstance(presented, str) or not secrets.compare_digest(
            presented, user.session.csrf
        ):
            raise OracleMCPError("CSRF_FAILED", "CSRF validation failed.", 403)
        return user

    def require_same_origin(self, request: Request) -> None:
        origin = request.headers.get("origin")
        if origin is None:
            referer = request.headers.get("referer")
            origin = _origin(referer) if referer else None
        if origin != self._origin:
            raise OracleMCPError("CSRF_FAILED", "Cross-origin request rejected.", 403)

    def set_session(
        self, response: Response, token: str, *, ttl_seconds: int | None = None
    ) -> None:
        response.set_cookie(
            self.session_cookie,
            token,
            max_age=min(ttl_seconds, _BROWSER_COOKIE_MAX_AGE)
            if ttl_seconds is not None
            else _BROWSER_COOKIE_MAX_AGE,
            secure=self.settings.secure_cookies,
            httponly=True,
            # Lax lets the MCP client's account-link URL open with the user signed in.
            samesite="lax",
            path="/",
        )

    def clear_session(self, response: Response) -> None:
        response.delete_cookie(
            self.session_cookie, path="/", secure=self.settings.secure_cookies, httponly=True
        )

    def login_secret(self, request: Request) -> tuple[str, bool]:
        """Browser-bound secret for pre-session forms and OIDC state."""
        current = request.cookies.get(self.login_cookie, "")
        if 32 <= len(current) <= 128:
            return current, False
        return secrets.token_urlsafe(32), True

    def set_login_secret(self, response: Response, value: str) -> None:
        response.set_cookie(
            self.login_cookie,
            value,
            max_age=900,
            secure=self.settings.secure_cookies,
            httponly=True,
            samesite="lax",
            path="/",
        )

    def login_csrf(self, secret: str) -> str:
        key = self.settings.resolve_secret("web_session_secret").encode("utf-8")
        return hmac.new(key, f"login|{secret}".encode(), hashlib.sha256).hexdigest()

    def require_login_csrf(self, request: Request, presented: str) -> None:
        self.require_same_origin(request)
        secret = request.cookies.get(self.login_cookie, "")
        if len(secret) < 32 or not secrets.compare_digest(presented, self.login_csrf(secret)):
            raise OracleMCPError("CSRF_FAILED", "CSRF validation failed.", 403)

    # --- Navigation ----------------------------------------------------------------------

    @staticmethod
    def safe_next(value: str | None) -> str:
        """Only same-site portal paths may be used as a return target."""
        if (
            not value
            or len(value) > 512
            or not value.startswith("/portal")
            or any(char in value for char in "\\\r\n\t")
            or "//" in value.split("?", 1)[0]
        ):
            return "/portal"
        parts = urlsplit(value)
        return "/portal" if parts.scheme or parts.netloc else value

    def login_redirect(self, request: Request) -> RedirectResponse:
        target = request.url.path if request.method == "GET" else "/portal"
        return RedirectResponse(f"/auth/login?next={quote(target)}", status_code=303)


def redirect(path: str, notice: str = "") -> RedirectResponse:
    separator = "&" if "?" in path else "?"
    return RedirectResponse(
        f"{path}{separator}notice={notice}" if notice else path, status_code=303
    )


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


NOTICES = {
    "linked": (
        "Your Oracle account is ready. Return to your assistant and repeat the query "
        "you wanted to make."
    ),
    "revoked": (
        "Access was removed and the password stored in the portal was deleted. Your "
        "Oracle account still exists."
    ),
    "removed": (
        "The account was removed from your list and its stored password was deleted. "
        "This does not delete the Oracle account."
    ),
    "session-revoked": (
        "Access for that session was removed. Signing in again will be required to use it."
    ),
    "submitted": (
        "Your request has been submitted for review. You can check its status here. "
        "The change has not run yet."
    ),
    "cancelled": (
        "The request was cancelled. This request can no longer be used to execute the change."
    ),
    "approved": (
        "Request approved. The change has not run yet; the next step takes place in the assistant."
    ),
    "rejected": "The request was rejected. The change is not authorized to run.",
    "reconciled": (
        "The outcome you verified in Oracle was recorded. This confirmation does not "
        "execute the change again."
    ),
    "saved": "Done, your changes were saved.",
}

ERROR_MESSAGES = {
    "ACCOUNT_DISABLED": (
        "Your portal access is blocked. Contact the administrator to review your account."
    ),
    "ACCOUNT_LINK_CHALLENGE_EXPIRED": (
        "This account setup link has expired. Ask your assistant for a new link."
    ),
    "ACCOUNT_LINK_CHALLENGE_FORBIDDEN": (
        "This link does not match your account or the database you want to use. Open "
        "the link your assistant gave you for that database."
    ),
    "ACCOUNT_LINK_CHALLENGE_INVALID": (
        "This link cannot be used with your account. Ask your assistant for a new one."
    ),
    "ACCOUNT_LINK_CHALLENGE_USED": (
        "This link has already been used. Check My Oracle accounts to see whether the "
        "account was added. You can update it there if needed."
    ),
    "APPROVAL_EXPIRED": (
        "This request has expired. If you still need the change, ask your assistant "
        "to prepare a new request."
    ),
    "AUDIT_PERSISTENCE_FAILED": (
        "We could not save the required activity record. For safety, we cannot "
        "complete the operation. Check its status before trying again."
    ),
    "CONNECTION_CONFIGURATION_CHANGED": (
        "This database's configuration has changed. Ask the service administrator to "
        "review the request and confirm what happened before continuing."
    ),
    "CSRF_FAILED": (
        "We could not verify that the form is still valid. Reload the page and "
        "complete this step again."
    ),
    "CLIENT_ACCESS_NOT_FOUND": (
        "We could not find that access under your account. Return to My sessions to "
        "review the list."
    ),
    "DATABASE_UNAVAILABLE": (
        "We cannot connect to Oracle right now. Try again later; if the problem "
        "continues, contact support."
    ),
    "DISABLED_CONNECTION": (
        "This database is not enabled in the portal. Contact the service "
        "administrator if you need to use it."
    ),
    "EXECUTION_CONFLICT": (
        "The request changed or no longer matches what was approved. Review its "
        "status before continuing. Do not execute the change again without checking "
        "what happened."
    ),
    "IDENTITY_PROVIDER_UNAVAILABLE": ("We cannot reach the sign-in service. Try again later."),
    "INSUFFICIENT_SCOPE": (
        "Your account does not have permission to do this. Contact the portal "
        "administrator if you need that access."
    ),
    "LOGIN_FAILED": "We could not complete your sign-in. Start again from the portal.",
    "LOGIN_REJECTED": (
        "We could not verify your Oracle username and password. Check your details "
        "before trying again."
    ),
    "OPERATION_FORBIDDEN": (
        "This action is not allowed with the current permissions and limits. Contact "
        "the portal administrator if you need help."
    ),
    "ORACLE_CREDENTIAL_REJECTED": (
        "We could not verify your Oracle username and password. Check your details "
        "before trying again."
    ),
    "ORACLE_DRIVER_UNSUPPORTED": (
        "This account needs a different Oracle connection mode. Contact the service "
        "administrator and share this error code."
    ),
    "PERSISTENCE_FORBIDDEN": (
        "This portal does not allow storing your password for future sessions."
    ),
    "RATE_LIMIT_EXCEEDED": (
        "You have made several attempts in a row. Wait a little before trying again."
    ),
    "REQUEST_NOT_FOUND": (
        "We could not find this request, or your account does not have permission to "
        "view it. Return to your request list."
    ),
    "SERVICE_UNAVAILABLE": (
        "The service is not available right now. Check your request's status before trying again."
    ),
    "SQL_VALIDATION_FAILED": (
        "Some of the submitted information could not be accepted. Review your entries "
        "and the form's instructions."
    ),
    "TRANSACTION_EXPIRED": (
        "This connection step has expired or has already been completed. Return to "
        "your assistant and start connecting again."
    ),
    "UNKNOWN_CONNECTION": (
        "This database is not configured in the portal. Choose an available database "
        "or contact the service administrator."
    ),
}
