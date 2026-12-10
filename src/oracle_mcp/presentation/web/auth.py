from __future__ import annotations

import json
import secrets
import uuid
from dataclasses import replace
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import RedirectResponse, Response

from oracle_mcp.application.operations import append_required
from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.credentials import CredentialPersistence
from oracle_mcp.domain.errors import OracleMCPError
from oracle_mcp.domain.identity import AuthenticationProvider, Principal
from oracle_mcp.infrastructure.oauth_provider import (
    PostgresOAuthProvider,
    oracle_login_principal,
)
from oracle_mcp.infrastructure.observability import METRICS
from oracle_mcp.infrastructure.oidc import KeycloakWebClient
from oracle_mcp.infrastructure.oracle.manager import validate_login
from oracle_mcp.infrastructure.postgres.repositories import AuditRecord, token_hash
from oracle_mcp.presentation.middleware import allow_form_redirect
from oracle_mcp.presentation.web.context import WebContext

Username = Annotated[str, Form(min_length=1, max_length=128)]
Password = Annotated[str, Form(min_length=1, max_length=1024)]
Token = Annotated[str, Form(min_length=32, max_length=256)]


def build_auth_router(web: WebContext, oauth: PostgresOAuthProvider | None) -> APIRouter:
    router = APIRouter(include_in_schema=False)
    container, settings = web.container, web.settings
    if settings.auth_provider is AuthenticationProvider.LOCAL and web.local_auth is None:
        return router
    keycloak = (
        KeycloakWebClient(settings)
        if settings.auth_provider is AuthenticationProvider.KEYCLOAK
        else None
    )

    async def audit(
        event: str, outcome: str, principal: Principal | None = None, **details: Any
    ) -> None:
        METRICS.count("authentication_total", event=event, outcome=outcome)
        await append_required(
            container.audit,
            AuditRecord(
                event_type=event,
                outcome=outcome,
                correlation_id=uuid.uuid4(),
                principal=principal,
                details=details,
            ),
        )

    async def open_session(
        request: Request,
        principal: Principal,
        user_id: uuid.UUID,
        target: str,
        *,
        ttl_seconds: int | None = None,
    ) -> Response:
        previous = await container.web_sessions.load(request.cookies.get(web.session_cookie))
        if previous is not None:
            await container.web_sessions.revoke(previous.user_id, previous.id)
        token = await container.web_sessions.create(
            principal,
            user_id,
            request.headers.get("user-agent"),
            ttl_seconds=ttl_seconds,
        )
        await audit("auth.web_login", "succeeded", principal)
        response = RedirectResponse(target, status_code=303)
        caps = [ttl for ttl in (ttl_seconds, settings.web_session_ttl) if ttl is not None]
        web.set_session(response, token, ttl_seconds=min(caps) if caps else None)
        response.delete_cookie(web.login_cookie, path="/", secure=settings.secure_cookies)
        return response

    @router.get("/auth/login")
    async def login(request: Request, next: str = "/portal") -> Response:
        target = web.safe_next(next)
        if await web.optional_user(request) is not None:
            return RedirectResponse(target, status_code=303)
        secret, _ = web.login_secret(request)
        if keycloak is not None:
            start = keycloak.start()
            await container.transactions.add(
                start.state,
                "oidc",
                json.dumps({"nonce": start.nonce, "verifier": start.verifier, "next": target}),
                ttl_seconds=600,
                browser_secret=secret,
            )
            response: Response = RedirectResponse(start.url, status_code=303)
        elif web.local_auth is not None:
            response = web.render(
                request,
                "local_login.html",
                login_csrf=web.login_csrf(secret),
                next=target,
                error="",
            )
        else:
            response = web.render(
                request,
                "oracle_login.html",
                targets=_targets(web),
                login_csrf=web.login_csrf(secret),
                next=target,
                transaction="",
                client_name="",
                redirect_host="",
                scopes=[],
                remember=settings.allow_persistent_credentials,
                remember_days=settings.persistent_credential_ttl // 86_400,
                consent_only=False,
                action="/auth/login",
                error="",
            )
        web.set_login_secret(response, secret)
        return response

    @router.get("/auth/callback")
    async def callback(
        request: Request,
        state: Annotated[str, Query(min_length=16, max_length=256)] = "",
        code: Annotated[str, Query(max_length=4096)] = "",
        error: Annotated[str, Query(max_length=256)] = "",
    ) -> Response:
        if keycloak is None:
            raise OracleMCPError("LOGIN_FAILED", "Keycloak login is not enabled.", 404)
        transaction = await container.transactions.consume(state, "oidc")
        browser = request.cookies.get(web.login_cookie, "")
        if (
            transaction is None
            or transaction.browser_hash is None
            or not secrets.compare_digest(transaction.browser_hash, token_hash(browser))
        ):
            await audit("auth.web_login", "denied", reason="state")
            raise OracleMCPError("LOGIN_FAILED", "The login transaction is not valid.", 400)
        if error or not code:
            await audit("auth.web_login", "failed", reason="provider_error")
            raise OracleMCPError("LOGIN_FAILED", "The identity provider denied the login.", 401)
        payload = json.loads(transaction.payload)
        try:
            principal = await keycloak.finish(code, payload["verifier"], payload["nonce"])
        except OracleMCPError as exc:
            await audit("auth.web_login", "failed", reason=exc.code)
            raise
        identity = await container.identities.login(principal)
        return await open_session(
            request, principal, identity.user_id, web.safe_next(payload["next"])
        )

    @router.post("/auth/logout")
    async def logout(request: Request) -> Response:
        user = await web.require_post(request)
        await container.web_sessions.revoke(user.session.user_id, user.session.id)
        await audit("auth.web_logout", "succeeded", user.principal)
        response = RedirectResponse(
            keycloak.logout_url() if keycloak is not None else "/", status_code=303
        )
        if keycloak is not None:
            allow_form_redirect(request, settings.realm_url)
        web.clear_session(response)
        return response

    if web.local_auth is not None:
        local_auth = web.local_auth

        @router.post("/auth/login")
        async def local_web_login(
            request: Request,
            csrf: Token,
            access_key: Token,
            next: Annotated[str, Form(max_length=512)] = "/portal",
        ) -> Response:
            web.require_login_csrf(request, csrf)
            target = web.safe_next(next)
            principal = await local_auth.browser_principal(access_key)
            if principal is None:
                await audit("auth.web_login", "failed", reason="access_key")
                return web.render(
                    request,
                    "local_login.html",
                    status_code=401,
                    login_csrf=csrf,
                    next=target,
                    error="LOGIN_REJECTED",
                )
            identity = await container.identities.login(principal)
            return await open_session(request, principal, identity.user_id, target)

    if oauth is None:
        return router

    async def verify(connection_id: str, username: str, password: str) -> DatabaseConnection:
        """Validate one Oracle login against an eligible authority, with throttling."""
        connection = _targets(web).get(connection_id)
        shared = settings.resolve_secret("prod_shared_username")
        if connection is None or (shared and username.strip().upper() == shared.upper()):
            raise OracleMCPError("OPERATION_FORBIDDEN", "Not an eligible login authority.", 403)
        key = f"{connection.id}|{username}"
        await container.throttle.hit("oracle-login", key)
        if not await validate_login(settings, connection, username.strip(), password):
            await audit("auth.oracle_login", "failed", connection=connection.id)
            raise OracleMCPError("LOGIN_REJECTED", "Oracle rejected the credentials.", 401)
        await container.throttle.clear("oracle-login", key)
        return connection

    def principal_for(connection: DatabaseConnection, username: str, *, browser: bool) -> Principal:
        return oracle_login_principal(
            public_base_url=settings.base_url,
            connection_id=connection.id,
            oracle_username=username,
            roles=frozenset({"oracle-user"}) | settings.oracle_roles(username),
            scopes=frozenset(),
            scope_limited=not browser,
        )

    def policy(requested: CredentialPersistence | None) -> CredentialPersistence:
        if not settings.allow_persistent_credentials:
            return CredentialPersistence.SESSION
        return requested or CredentialPersistence.UNTIL_REVOKED

    def selected_ttl(persistence: CredentialPersistence) -> int | None:
        if persistence is CredentialPersistence.PERSISTED:
            return settings.persistent_credential_ttl
        return None

    @router.post("/auth/login")
    async def oracle_web_login(
        request: Request,
        csrf: Token,
        connection_id: Annotated[str, Form(min_length=3, max_length=63)],
        username: Username,
        password: Password,
        next: Annotated[str, Form(max_length=512)] = "/portal",
        persistence_mode: Annotated[CredentialPersistence | None, Form()] = None,
    ) -> Response:
        web.require_login_csrf(request, csrf)
        try:
            connection = await verify(connection_id, username, password)
        except OracleMCPError as exc:
            if exc.code not in {"LOGIN_REJECTED", "DATABASE_UNAVAILABLE", "RATE_LIMIT_EXCEEDED"}:
                raise
            return web.render(
                request,
                "oracle_login.html",
                status_code=exc.status_code,
                targets=_targets(web),
                login_csrf=csrf,
                next=web.safe_next(next),
                transaction="",
                client_name="",
                redirect_host="",
                scopes=[],
                remember=settings.allow_persistent_credentials,
                remember_days=settings.persistent_credential_ttl // 86_400,
                consent_only=False,
                action="/auth/login",
                error=exc.code,
            )
        principal = principal_for(connection, username, browser=True)
        identity = await container.identities.login(principal)
        persistence = policy(persistence_mode)
        if persistence is not CredentialPersistence.SESSION:
            await container.accounts.store_validated(
                identity, connection, username, password, persistence, principal.session_id
            )
        return await open_session(
            request,
            principal,
            identity.user_id,
            web.safe_next(next),
            ttl_seconds=selected_ttl(persistence),
        )

    @router.get("/auth/oracle/login")
    async def oauth_login(
        request: Request, tx: Annotated[str, Query(min_length=32, max_length=256)]
    ) -> Response:
        pending = await oauth.pending(tx)
        if pending is None:
            raise OracleMCPError("TRANSACTION_EXPIRED", "The authorization expired.", 400)
        user = await web.optional_user(request) if settings.allow_persistent_credentials else None
        secret, _ = web.login_secret(request)
        redirect_uri = str(pending.params.redirect_uri)
        # Browsers apply form-action to the redirect that returns to the client.
        allow_form_redirect(request, redirect_uri)
        response = web.render(
            request,
            "oracle_login.html",
            user=user,
            targets=_targets(web),
            login_csrf=user.session.csrf if user is not None else web.login_csrf(secret),
            next="",
            transaction=tx,
            client_name=pending.client_name,
            redirect_host=urlsplit(redirect_uri).netloc or urlsplit(redirect_uri).scheme,
            scopes=pending.params.scopes or oauth.required_scopes,
            remember=settings.allow_persistent_credentials,
            remember_days=settings.persistent_credential_ttl // 86_400,
            consent_only=user is not None,
            action="/auth/oracle/login",
            error="",
        )
        web.set_login_secret(response, secret)
        return response

    @router.post("/auth/oracle/login")
    async def oauth_login_submit(
        request: Request,
        csrf: Token,
        transaction: Token,
        connection_id: Annotated[str, Form(min_length=3, max_length=63)] = "",
        username: Username = "",
        password: Password = "",
        persistence_mode: Annotated[CredentialPersistence | None, Form()] = None,
    ) -> Response:
        pending = await oauth.pending(transaction)
        if pending is None:
            raise OracleMCPError("TRANSACTION_EXPIRED", "The authorization expired.", 400)
        redirect_uri = str(pending.params.redirect_uri)
        allow_form_redirect(request, redirect_uri)
        persistence = policy(persistence_mode)
        ttl_seconds = selected_ttl(persistence)
        if not (connection_id or username or password) and settings.allow_persistent_credentials:
            user = await web.require_post(request)
            principal = replace(
                user.session.principal, session_id=secrets.token_urlsafe(24), scope_limited=True
            )
            location = await oauth.complete_authorization(
                transaction, principal, user.identity.user_id, refresh_ttl_seconds=ttl_seconds
            )
            if location is None:
                raise OracleMCPError("TRANSACTION_EXPIRED", "The authorization expired.", 400)
            await audit(
                "auth.oauth_authorized", "succeeded", principal, client_id=pending.client_id
            )
            return RedirectResponse(location, status_code=303)

        web.require_login_csrf(request, csrf)
        try:
            connection = await verify(connection_id, username, password)
        except OracleMCPError as exc:
            if exc.code not in {"LOGIN_REJECTED", "DATABASE_UNAVAILABLE", "RATE_LIMIT_EXCEEDED"}:
                raise
            return web.render(
                request,
                "oracle_login.html",
                status_code=exc.status_code,
                targets=_targets(web),
                login_csrf=csrf,
                next="",
                transaction=transaction,
                client_name=pending.client_name,
                redirect_host=urlsplit(redirect_uri).netloc or urlsplit(redirect_uri).scheme,
                scopes=pending.params.scopes or oauth.required_scopes,
                remember=settings.allow_persistent_credentials,
                remember_days=settings.persistent_credential_ttl // 86_400,
                consent_only=False,
                action="/auth/oracle/login",
                error=exc.code,
            )
        principal = principal_for(connection, username, browser=False)
        identity = await container.identities.login(principal)

        async def store_account() -> None:
            await container.accounts.store_validated(
                identity, connection, username, password, persistence, principal.session_id
            )

        location = await oauth.complete_authorization(
            transaction,
            principal,
            identity.user_id,
            refresh_ttl_seconds=ttl_seconds,
            before_grant=store_account,
        )
        if location is None:
            raise OracleMCPError("TRANSACTION_EXPIRED", "The authorization expired.", 400)
        await audit("auth.oauth_authorized", "succeeded", principal, client_id=pending.client_id)
        if persistence is not CredentialPersistence.SESSION:
            browser = replace(principal, scope_limited=False, session_id=secrets.token_urlsafe(24))
            return await open_session(
                request, browser, identity.user_id, location, ttl_seconds=ttl_seconds
            )
        response = RedirectResponse(location, status_code=303)
        response.delete_cookie(web.login_cookie, path="/", secure=settings.secure_cookies)
        return response

    return router


def _targets(web: WebContext) -> dict[str, DatabaseConnection]:
    configured = set(web.settings.oracle_auth_connection_ids)
    return {
        connection.id: connection
        for connection in web.container.registry.list_available()
        if connection.id in configured and connection.authentication_enabled
    }
