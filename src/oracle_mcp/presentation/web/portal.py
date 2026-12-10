from __future__ import annotations

import asyncio
import csv
import io
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from oracle_mcp.application.authorization import ASSIGNABLE_ROLES, Capability
from oracle_mcp.application.change_service import ChangeView
from oracle_mcp.application.operations import append_required
from oracle_mcp.domain.approvals import ApprovalState
from oracle_mcp.domain.connections import DatabaseConnection
from oracle_mcp.domain.credentials import CredentialPersistence
from oracle_mcp.domain.errors import OracleMCPError, ValidationError
from oracle_mcp.infrastructure.oauth_provider import PostgresOAuthProvider
from oracle_mcp.infrastructure.postgres.repositories import AuditFilter, AuditRecord
from oracle_mcp.presentation.web.context import LANGUAGES, PortalUser, WebContext, redirect

PAGE_SIZE = 50
EXPORT_LIMIT = 5000


async def _current_user(request: Request) -> PortalUser:
    web: WebContext = request.app.state.web
    return await web.require_user(request)


async def _verified_post(request: Request) -> PortalUser:
    web: WebContext = request.app.state.web
    return await web.require_post(request)


User = Annotated[PortalUser, Depends(_current_user)]
Post = Annotated[PortalUser, Depends(_verified_post)]


def build_portal_router(web: WebContext, oauth: PostgresOAuthProvider | None) -> APIRouter:
    router = APIRouter(include_in_schema=False)
    container, settings = web.container, web.settings

    def visible(user: PortalUser) -> list[DatabaseConnection]:
        return [
            connection
            for connection in container.registry.list_available()
            if container.authorization.can_discover(user.principal, connection)
        ]

    def persistence(value: str) -> CredentialPersistence:
        if not value:
            return (
                CredentialPersistence.UNTIL_REVOKED
                if settings.allow_persistent_credentials
                else CredentialPersistence.SESSION
            )
        try:
            return CredentialPersistence(value)
        except ValueError as exc:
            raise ValidationError("Unknown persistence policy.") from exc

    @router.get("/")
    async def landing(request: Request) -> Response:
        user = await web.optional_user(request)
        return web.render(request, "landing.html", user=user)

    @router.get("/language/{language}")
    async def language(request: Request, language: str, next: str = "/") -> Response:
        target = "/" if next == "/" else web.safe_next(next)
        response = RedirectResponse(target, status_code=303)
        if language in LANGUAGES:
            response.set_cookie(
                "oracle_mcp_lang",
                language,
                max_age=31_536_000,
                secure=settings.secure_cookies,
                httponly=True,
                samesite="lax",
            )
        return response

    @router.get("/portal")
    async def dashboard(request: Request, user: User) -> Response:
        connections = visible(user)
        accounts = await container.credentials.statuses(user.principal, connections)
        requests = await container.changes.list_mine(user.identity.user_id, limit=5)
        pending = (
            len(await container.changes.list_for_approval(user.principal, pending_only=True))
            if container.authorization.allows(user.principal, Capability.CHANGE_APPROVE)
            else None
        )
        events, _ = await container.audit.search(
            AuditFilter(subject=user.principal.stable_key), limit=8
        )
        return web.render(
            request,
            "dashboard.html",
            user=user,
            rows=list(zip(connections, accounts, strict=True)),
            shared={item.id: container.credentials.shared_available(item) for item in connections},
            requests=requests,
            pending=pending,
            events=events,
            client_accesses=await container.client_accesses.list_for_user(user.identity.user_id),
        )

    # --- Accounts --------------------------------------------------------------------

    @router.get("/portal/accounts")
    async def accounts(request: Request, user: User) -> Response:
        connections = visible(user)
        rows = [
            (
                connection,
                await container.credentials.bindings_for_user(user.principal, connection),
                container.credentials.shared_available(connection),
            )
            for connection in connections
        ]
        return web.render(request, "accounts.html", user=user, rows=rows)

    async def link_page(
        request: Request,
        user: PortalUser,
        connection: DatabaseConnection,
        action: str,
        *,
        error: str = "",
        status_code: int = 200,
        username: str = "",
    ) -> Response:
        return web.render(
            request,
            "link.html",
            user=user,
            status_code=status_code,
            connection=connection,
            action=action,
            allow_persistent=settings.allow_persistent_credentials,
            session_hours=round(settings.direct_login_credential_ttl / 3600, 1),
            persistent_days=settings.persistent_credential_ttl // 86_400,
            error=error,
            username=username,
        )

    @router.get("/portal/accounts/link/{token}")
    async def link_challenge(request: Request, token: str, user: User) -> Response:
        _, connection = await container.accounts.inspect(user.principal, token)
        return await link_page(request, user, connection, f"/portal/accounts/link/{token}")

    @router.post("/portal/accounts/link/{token}")
    async def link_challenge_submit(
        request: Request,
        token: str,
        user: Post,
        username: Annotated[str, Form(min_length=1, max_length=128)],
        password: Annotated[str, Form(min_length=1, max_length=1024)],
        persistence_mode: Annotated[str, Form()] = "",
    ) -> Response:
        try:
            await container.accounts.complete_challenge(
                user.identity, token, username, password, persistence(persistence_mode)
            )
        except OracleMCPError as exc:
            if exc.code != "ORACLE_CREDENTIAL_REJECTED":
                raise
            _, connection = await container.accounts.inspect(user.principal, token)
            return await link_page(
                request, user, connection, f"/portal/accounts/link/{token}",
                error=exc.code, status_code=401, username=username,
            )  # fmt: skip
        return redirect("/portal/accounts", "linked")

    @router.get("/portal/accounts/{connection_id}/link")
    async def link_direct(request: Request, connection_id: str, user: User) -> Response:
        connection = container.registry.get(connection_id)
        container.authorization.require(user.principal, connection, Capability.ACCOUNT_MANAGE)
        return await link_page(request, user, connection, f"/portal/accounts/{connection.id}/link")

    @router.post("/portal/accounts/{connection_id}/link")
    async def link_direct_submit(
        request: Request,
        connection_id: str,
        user: Post,
        username: Annotated[str, Form(min_length=1, max_length=128)],
        password: Annotated[str, Form(min_length=1, max_length=1024)],
        persistence_mode: Annotated[str, Form()] = "",
    ) -> Response:
        try:
            await container.accounts.link_directly(
                user.identity, connection_id, username, password, persistence(persistence_mode)
            )
        except OracleMCPError as exc:
            if exc.code != "ORACLE_CREDENTIAL_REJECTED":
                raise
            return await link_page(
                request, user, container.registry.get(connection_id),
                f"/portal/accounts/{connection_id}/link",
                error=exc.code, status_code=401, username=username,
            )  # fmt: skip
        return redirect("/portal/accounts", "linked")

    @router.post("/portal/accounts/bindings/{binding_id}/revoke")
    async def revoke_account(binding_id: uuid.UUID, user: Post) -> Response:
        await container.accounts.revoke(user.principal, binding_id, remove=False)
        return redirect("/portal/accounts", "revoked")

    @router.post("/portal/accounts/bindings/{binding_id}/remove")
    async def remove_account(binding_id: uuid.UUID, user: Post) -> Response:
        await container.accounts.revoke(user.principal, binding_id, remove=True)
        return redirect("/portal/accounts", "removed")

    # --- Sessions --------------------------------------------------------------------

    @router.get("/portal/sessions")
    async def sessions(request: Request, user: User) -> Response:
        return web.render(
            request,
            "sessions.html",
            user=user,
            web_sessions=await container.web_sessions.list_active(user.identity.user_id),
            oauth_sessions=(
                await oauth.sessions_for_user(user.identity.user_id) if oauth is not None else None
            ),
            client_accesses=await container.client_accesses.list_for_user(user.identity.user_id),
            keycloak_account_url=(
                f"{settings.realm_url}/account/#/security/signingin"
                if settings.auth_provider.value == "keycloak"
                else None
            ),
        )

    @router.post("/portal/sessions/clients/{access_id}/label")
    async def rename_client(
        access_id: uuid.UUID,
        user: Post,
        label: Annotated[str, Form(min_length=1, max_length=80)],
    ) -> Response:
        await container.client_accesses.rename(
            user.principal, user.identity.user_id, access_id, label
        )
        return redirect("/portal/sessions", "saved")

    async def audit_session(user: PortalUser, event: str) -> None:
        await append_required(
            container.audit,
            AuditRecord(
                event_type=event,
                outcome="succeeded",
                correlation_id=uuid.uuid4(),
                principal=user.principal,
            ),
        )

    @router.post("/portal/sessions/web/{session_id}/revoke")
    async def revoke_web_session(session_id: uuid.UUID, user: Post) -> Response:
        await container.web_sessions.revoke(user.identity.user_id, session_id)
        await audit_session(user, "session.web_revoked")
        return redirect("/portal/sessions", "session-revoked")

    @router.post("/portal/sessions/web/revoke-others")
    async def revoke_other_sessions(user: Post) -> Response:
        await container.web_sessions.revoke_all(user.identity.user_id, keep=user.session.id)
        await audit_session(user, "session.web_revoked_others")
        return redirect("/portal/sessions", "session-revoked")

    @router.post("/portal/sessions/oauth/{family_id}/revoke")
    async def revoke_oauth_session(family_id: uuid.UUID, user: Post) -> Response:
        if oauth is not None:
            await oauth.revoke_user_session(user.identity.user_id, family_id)
            await audit_session(user, "session.oauth_revoked")
        return redirect("/portal/sessions", "session-revoked")

    # --- Connections -----------------------------------------------------------------

    @router.get("/portal/connections")
    async def connections(request: Request, user: User, check: str = "") -> Response:
        targets = visible(user)
        result: dict[str, bool] = {}
        for target in targets:
            if target.id == check:
                result[target.id] = await _reachable(target)
        return web.render(
            request,
            "connections.html",
            user=user,
            connections=targets,
            limits={item.id: container.queries.limits(item) for item in targets},
            shared={item.id: container.credentials.shared_available(item) for item in targets},
            reachable=result,
        )

    # --- Requests and approvals ------------------------------------------------------

    @router.get("/portal/requests")
    async def my_requests(
        request: Request,
        user: User,
        q: Annotated[str, Query(max_length=100)] = "",
        state: Annotated[str, Query(max_length=32)] = "",
    ) -> Response:
        views = await container.changes.list_mine(user.identity.user_id)
        return web.render(
            request,
            "requests.html",
            user=user,
            views=_filter_views(views, q, state),
            title="My requests",
            mine=True,
            q=q,
            state=state,
            states=list(ApprovalState),
        )

    @router.get("/portal/approvals")
    async def approvals(
        request: Request,
        user: User,
        history: bool = False,
        q: Annotated[str, Query(max_length=100)] = "",
        state: Annotated[str, Query(max_length=32)] = "",
    ) -> Response:
        views = await container.changes.list_for_approval(user.principal, pending_only=not history)
        return web.render(
            request,
            "requests.html",
            user=user,
            views=_filter_views(views, q, state),
            title="Approval center",
            mine=False,
            history=history,
            q=q,
            state=state,
            states=list(ApprovalState),
        )

    @router.get("/portal/requests/{request_id}")
    async def request_detail(request: Request, request_id: uuid.UUID, user: User) -> Response:
        view = await container.changes.get(user.principal, request_id, for_decision=True)
        own = (view.requester.issuer, view.requester.subject) == user.principal.stable_key
        connection = container.registry.get(view.connection_id)
        approver = container.authorization.allows(
            user.principal, Capability.CHANGE_APPROVE, connection.environment
        )
        can_decide = approver and not own
        if not view.request.independent_required and not connection.approval_required:
            can_decide = own or approver
        return web.render(
            request,
            "request_detail.html",
            user=user,
            view=view,
            data=view.summary(settings.base_url),
            own=own,
            can_decide=can_decide,
            production=connection.environment.value == "production",
            execution_enabled=settings.enable_production_execution,
        )

    @router.post("/portal/requests/{request_id}/submit")
    async def submit_request(request_id: uuid.UUID, user: Post) -> Response:
        await container.changes.submit(user.principal, request_id)
        return redirect(f"/portal/requests/{request_id}", "submitted")

    @router.post("/portal/requests/{request_id}/cancel")
    async def cancel_request(request_id: uuid.UUID, user: Post) -> Response:
        await container.changes.cancel(user.principal, request_id)
        return redirect(f"/portal/requests/{request_id}", "cancelled")

    @router.post("/portal/requests/{request_id}/decide")
    async def decide_request(
        request_id: uuid.UUID,
        user: Post,
        decision: Annotated[str, Form(pattern="^(approve|reject)$")],
        reason: Annotated[str, Form(max_length=2000)] = "",
    ) -> Response:
        approve = decision == "approve"
        await container.changes.decide(
            user.principal, user.identity.user_id, request_id, approve=approve, reason=reason
        )
        return redirect(f"/portal/requests/{request_id}", "approved" if approve else "rejected")

    @router.post("/portal/requests/{request_id}/reconcile")
    async def reconcile_request(
        request_id: uuid.UUID,
        user: Post,
        outcome: Annotated[str, Form(pattern="^(executed|failed)$")],
        reason: Annotated[str, Form(max_length=2000)],
    ) -> Response:
        await container.changes.reconcile(
            user.principal,
            user.identity.user_id,
            request_id,
            executed=outcome == "executed",
            reason=reason,
        )
        return redirect(f"/portal/requests/{request_id}", "reconciled")

    # --- Administration --------------------------------------------------------------

    @router.get("/portal/admin")
    async def admin(
        request: Request, user: User, q: Annotated[str, Query(max_length=100)] = ""
    ) -> Response:
        users = await container.admin.users(user.principal, q or None, limit=100)
        return web.render(
            request,
            "admin.html",
            user=user,
            users=users,
            q=q,
            roles=ASSIGNABLE_ROLES,
            connections=container.registry.list_registered(),
            shared={
                item.id: container.credentials.shared_available(item)
                for item in container.registry.list_registered()
            },
            unknown=await container.changes.list_unknown(user.principal),
            status=await _operational_status(web),
            settings_view=_settings_view(web),
        )

    @router.post("/portal/admin/users/{user_id}/roles")
    async def set_roles(request: Request, user_id: uuid.UUID, user: Post) -> Response:
        form = await request.form()
        roles = {str(value) for value in form.getlist("roles")}
        await container.admin.set_roles(user.principal, user.identity.user_id, user_id, roles)
        return redirect("/portal/admin", "saved")

    @router.post("/portal/admin/users/{user_id}/status")
    async def set_status(
        user_id: uuid.UUID, user: Post, enabled: Annotated[str, Form(pattern="^(yes|no)$")]
    ) -> Response:
        await container.admin.set_enabled(
            user.principal, user.identity.user_id, user_id, enabled=enabled == "yes"
        )
        if enabled == "no":
            await container.web_sessions.revoke_all(user_id)
            await container.accounts.admin_revoke_user(user.principal, user_id)
            if oauth is not None:
                await oauth.revoke_all_for_user(user_id)
        return redirect("/portal/admin", "saved")

    @router.post("/portal/admin/users/{user_id}/revoke")
    async def revoke_user(user_id: uuid.UUID, user: Post) -> Response:
        await container.accounts.admin_revoke_user(user.principal, user_id)
        await container.web_sessions.revoke_all(user_id)
        if oauth is not None:
            await oauth.revoke_all_for_user(user_id)
        return redirect("/portal/admin", "revoked")

    # --- Audit -----------------------------------------------------------------------

    @router.get("/portal/audit")
    async def audit(
        request: Request,
        user: User,
        since: str = "",
        until: str = "",
        person: Annotated[str, Query(max_length=255)] = "",
        connection: Annotated[str, Query(max_length=63)] = "",
        event: Annotated[str, Query(max_length=64)] = "",
        outcome: Annotated[str, Query(max_length=32)] = "",
        correlation: Annotated[str, Query(max_length=36)] = "",
        page: Annotated[int, Query(ge=1, le=10_000)] = 1,
        export: str = "",
    ) -> Response:
        container.authorization.require_global(user.principal, Capability.AUDIT_READ)
        criteria = AuditFilter(
            since=_date(since),
            until=_date(until, end=True),
            user=person or None,
            connection_id=connection or None,
            event_type=event or None,
            outcome=outcome or None,
            correlation_id=_uuid_or_none(correlation),
        )
        filters = {
            "since": since, "until": until, "person": person, "connection": connection,
            "event": event, "outcome": outcome, "correlation": correlation,
        }  # fmt: skip
        if export == "csv":
            rows, total = await container.audit.search(criteria, limit=EXPORT_LIMIT)
            await append_required(
                container.audit,
                AuditRecord(
                    event_type="audit.exported",
                    outcome="succeeded",
                    correlation_id=uuid.uuid4(),
                    principal=user.principal,
                    row_count=len(rows),
                    details={key: value for key, value in filters.items() if value},
                ),
            )
            return _csv(rows)
        events, total = await container.audit.search(
            criteria, limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE
        )
        return web.render(
            request,
            "audit.html",
            user=user,
            events=events,
            total=total,
            page=page,
            pages=max(1, -(-total // PAGE_SIZE)),
            filters=filters,
            connections=container.registry.list_registered(),
            export_limit=EXPORT_LIMIT,
        )

    @router.get("/portal/clients")
    async def clients(request: Request, user: User) -> Response:
        return web.render(request, "clients.html", user=user, mcp_url=f"{settings.base_url}/mcp")

    return router


async def _reachable(connection: DatabaseConnection) -> bool:
    """TCP reachability of a registered listener only; no credentials are used."""
    try:
        async with asyncio.timeout(3):
            _, writer = await asyncio.open_connection(connection.host, connection.port)
        writer.close()
        return True
    except (OSError, TimeoutError):
        return False


async def _operational_status(web: WebContext) -> dict[str, Any]:
    postgres = True
    revision = "—"
    try:
        async with web.container.engine.connect() as connection:
            revision = str(
                (
                    await connection.execute(text("SELECT version_num FROM alembic_version"))
                ).scalar_one()
            )
    except SQLAlchemyError:
        postgres = False
    return {"postgres": postgres, "revision": revision, **web.container.pools.utilization}


def _settings_view(web: WebContext) -> list[tuple[str, str]]:
    """Operational configuration that contains no secrets or infrastructure addresses."""
    names = (
        "environment", "auth_provider", "oracle_driver_mode", "enable_production_execution",
        "allow_persistent_credentials", "direct_login_credential_ttl",
        "persistent_credential_ttl", "web_session_ttl", "web_session_idle_ttl", "approval_ttl",
        "account_link_ttl", "max_query_rows", "max_response_bytes", "query_timeout",
        "max_concurrent_per_user", "throttle_attempts", "throttle_window",
        "change_max_affected_rows", "audit_retention_days",
    )  # fmt: skip
    return [(name, str(getattr(web.settings, name))) for name in names]


def _date(value: str, *, end: bool = False) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ValidationError("Dates use the YYYY-MM-DD format.") from exc
    return parsed + timedelta(days=1) if end else parsed


def _uuid_or_none(value: str) -> uuid.UUID | None:
    if not value:
        return None
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise ValidationError("The correlation identifier is not valid.") from exc


def _csv(rows: list[Any]) -> Response:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    names = (
        "created_at", "event_type", "outcome", "display_name", "auth_provider",
        "connection_public_id", "environment", "credential_mode", "operation", "row_count",
        "duration_ms", "fingerprint", "approval_request_id", "correlation_id",
    )  # fmt: skip
    writer.writerow(names)
    for row in rows:
        writer.writerow([_cell(getattr(row, name)) for name in names])
    return Response(
        buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="oracle-mcp-audit.csv"'},
    )


def _cell(value: Any) -> str:
    rendered = "" if value is None else str(value)
    # Neutralize spreadsheet formulas in attacker-influenced values.
    return f"'{rendered}" if rendered[:1] in {"=", "+", "-", "@", "\t", "\r"} else rendered


def _filter_views(views: list[ChangeView], query: str, state: str) -> list[ChangeView]:
    needle = query.strip().casefold()
    return [
        view
        for view in views
        if (not state or view.state.value == state)
        and (
            not needle
            or needle
            in " ".join(
                (
                    view.connection_id,
                    view.plan.operation,
                    *view.plan.target_objects,
                )
            ).casefold()
        )
    ]
