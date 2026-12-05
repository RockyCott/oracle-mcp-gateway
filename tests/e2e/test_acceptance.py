"""Acceptance scenarios on disposable synthetic infrastructure."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
from typing import Any

import httpx
import pytest

from tests.e2e.support import (
    KEYCLOAK_APP,
    ORACLE_APP,
    Browser,
    Tokens,
    authorize,
    compose,
    environment,
    link_account,
    mcp,
    oracle_value,
    wait_ready,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("ORACLE_MCP_E2E") != "1", reason="run scripts/run_e2e.py"
)
STATE: dict[str, Any] = {}


@pytest.fixture(scope="module", autouse=True)
def environment_ready() -> None:
    wait_ready(KEYCLOAK_APP)
    wait_ready(ORACLE_APP)


def developer() -> Tokens:
    if "developer" not in STATE:
        STATE["developer"] = authorize(KEYCLOAK_APP, username="local-developer")
    return STATE["developer"]


def developer_browser() -> Browser:
    if "browser" not in STATE:
        browser = Browser()
        browser.portal(username="local-developer")
        STATE["browser"] = browser
    return STATE["browser"]


def audit_page(query: str, *, username: str = "local-auditor") -> str:
    browser = Browser()
    page = browser.portal(f"/audit?{query}", username=username)
    if "/portal/audit" not in str(page.url) or query not in str(page.url):
        page = browser.portal(f"/audit?{query}")
    assert page.status_code == 200
    return page.text


async def test_01_direct_oracle_login_and_restart() -> None:
    tokens = authorize(ORACLE_APP, username="ADA")
    async with mcp(tokens) as call:
        tools = {tool.name for tool in await call.client.list_tools()}
        assert {"list_connections", "execute_query", "compare_schemas"} <= tools
        result = await call(
            "execute_query",
            connection_id="oracle-develop",
            sql="SELECT code, full_name FROM academic.students WHERE code = :code",
            binds={"code": "S001"},
        )
        assert result["status"] == "success", result
        assert result["credential_mode"] == "personal"
        assert result["data"]["rows"] == [["S001", "Synthetic develop One"]]
        correlation = result["correlation_id"]

    # The portal in Oracle mode: ALAN is an auditor by explicit operator mapping.
    browser = Browser()
    page = browser.get(f"{ORACLE_APP}/portal/audit?correlation={correlation}")
    page = browser.submit(
        page,
        {"connection_id": "oracle-develop", "username": "ALAN", "password": "Synthetic_alan_1"},
    )
    page = browser.get(f"{ORACLE_APP}/portal/audit?correlation={correlation}")
    assert page.text.count("query.executed") == 2, page.text
    assert "started" in page.text and "succeeded" in page.text

    compose("restart", "app-oracle")
    wait_ready(ORACLE_APP)
    # Opaque tokens, the session credential and the browser session are durable.
    async with mcp(tokens) as call:
        result = await call(
            "execute_query", connection_id="oracle-develop", sql="SELECT 1 AS one FROM dual"
        )
        assert result["status"] == "success", result
    assert browser.get(f"{ORACLE_APP}/portal/audit").status_code == 200

    # Refresh rotation: replaying the old refresh token kills the whole session.
    def refresh(value: str) -> httpx.Response:
        return httpx.post(
            tokens.token_endpoint,
            data={
                "grant_type": "refresh_token",
                "refresh_token": value,
                "client_id": tokens.client_id,
            },
        )

    rotated = refresh(tokens.refresh)
    assert rotated.status_code == 200, rotated.text
    assert refresh(tokens.refresh).status_code in {400, 401}
    assert refresh(rotated.json()["refresh_token"]).status_code in {400, 401}
    denied = httpx.post(
        f"{ORACLE_APP}/mcp",
        json={},
        headers={"Authorization": f"Bearer {rotated.json()['access_token']}"},
    )
    assert denied.status_code == 401


async def test_02_keycloak_login_issuer_audience_roles_scopes() -> None:
    tokens = developer()
    payload = tokens.access.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    assert claims["iss"] == f"{environment()['KEYCLOAK_PUBLIC_URL']}/realms/oracle-mcp"
    audience = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
    assert "oracle-mcp" in audience
    assert "oracle-developer" in claims["realm_access"]["roles"]
    assert {"openid", "oracle:read", "oracle:change"} <= set(claims["scope"].split())
    async with mcp(tokens) as call:
        assert len(await call.client.list_tools()) >= 25
        result = await call("list_connections")
        assert {item["connection_id"] for item in result["connections"]} == {
            "oracle-develop",
            "oracle-production",
        }
        assert "oracle-develop:1521" not in json.dumps(result)
        unknown = await call(
            "execute_query", connection_id="not-registered", sql="SELECT 1 FROM dual"
        )
        assert unknown["code"] == "UNKNOWN_CONNECTION"
        denied_audit = audit_page(f"correlation={unknown['correlation_id']}")
        assert "denied" in denied_audit and "query.executed" in denied_audit

    unprivileged = authorize(KEYCLOAK_APP, username="local-no-role", scopes="openid oracle:read")
    async with mcp(unprivileged) as call:
        assert (await call("list_connections"))["connections"] == []
        result = await call("list_schemas", connection_id="oracle-develop")
        assert result["code"] == "INSUFFICIENT_SCOPE"


async def test_03_account_linking() -> None:
    query = {
        "connection_id": "oracle-develop",
        "sql": "SELECT COUNT(*) AS n FROM academic.students",
    }
    async with mcp(developer()) as call:
        pending = await call("execute_query", **query)
        assert pending["status"] == "action_required", pending
        assert pending["action"]["type"] == "link_account"
        url = pending["action"]["url"]
        assert url.startswith(f"{KEYCLOAK_APP}/portal/accounts/link/")

        stranger = Browser()
        page = stranger.portal(username="local-user")
        assert stranger.get(url).status_code in {403, 404}

        browser = developer_browser()
        wrong = link_account(browser, url, "ADA_UNKNOWN")
        assert wrong.status_code == 401
        page = link_account(browser, url, "ADA")
        assert "notice=linked" in str(page.url), page.text
        assert "ADA" in page.text and "Synthetic_ada_1" not in page.text
        assert browser.get(url).status_code in {400, 409, 410}

        status = await call(
            "get_account_link_status", challenge_id=pending["action"]["challenge_id"]
        )
        assert "Synthetic" not in json.dumps(status)
        result = await call("execute_query", **query)
        assert result["status"] == "success" and str(result["data"]["rows"][0][0]) == "3"
    events = audit_page(f"correlation={result['correlation_id']}")
    assert "local-developer" in events and "Personal account" in events


async def test_04_shared_production_access_is_attributed_and_read_only() -> None:
    async with mcp(developer()) as call:
        result = await call(
            "execute_query",
            connection_id="oracle-production",
            sql="SELECT USER AS who FROM dual",
        )
        assert result["status"] == "success", result
        assert result["credential_mode"] == "shared_readonly"
        assert result["data"]["rows"] == [["MCP_READONLY"]]
        events = audit_page(f"correlation={result['correlation_id']}")
        assert "local-developer" in events and "Shared read-only account" in events
        for sql in (
            "DELETE FROM academic.students",
            "SELECT code FROM academic.students FOR UPDATE",
            "BEGIN NULL; END;",
            "SELECT amount FROM academic.salaries",
            "SELECT username FROM sys.dba_users",
        ):
            rejected = await call("execute_query", connection_id="oracle-production", sql=sql)
            assert rejected["status"] == "error", (sql, rejected)
        denied = await call(
            "prepare_change",
            connection_id="oracle-production",
            sql="UPDATE academic.students SET status = 'INACTIVE' WHERE code = 'S001'",
            justification="Shared accounts must never prepare a change",
        )
        assert denied["status"] == "action_required", denied
        assert denied["code"] == "ORACLE_ACCOUNT_LINK_REQUIRED"
    assert oracle_value("oracle-production", "SELECT COUNT(*) FROM academic.students") == "3"


async def test_05_personal_production_precedence() -> None:
    sql = "SELECT USER AS who FROM dual"
    async with mcp(developer()) as call:
        link = await call("request_account_link", connection_id="oracle-production")
        page = link_account(developer_browser(), link["action"]["url"], "ADA")
        assert "notice=linked" in str(page.url)
        auto = await call("execute_query", connection_id="oracle-production", sql=sql)
        assert (auto["credential_mode"], auto["data"]["rows"]) == ("personal", [["ADA"]])
        shared = await call(
            "execute_query",
            connection_id="oracle-production",
            sql=sql,
            credential_mode="shared_readonly",
        )
        assert (shared["credential_mode"], shared["data"]["rows"]) == (
            "shared_readonly",
            [["MCP_READONLY"]],
        )


async def test_06_invalid_personal_credential_fails_closed() -> None:
    oracle_value("oracle-production", 'ALTER USER ada IDENTIFIED BY "Synthetic_changed_1"')
    compose("restart", "app-keycloak")  # drop pooled sessions opened with the old password
    wait_ready(KEYCLOAK_APP)
    sql = "SELECT USER AS who FROM dual"
    async with mcp(developer()) as call:
        for _ in range(2):
            result = await call("execute_query", connection_id="oracle-production", sql=sql)
            assert result["status"] == "action_required", result
            assert result["code"] == "ORACLE_CREDENTIAL_INVALID"
        explicit = await call(
            "execute_query",
            connection_id="oracle-production",
            sql=sql,
            credential_mode="shared_readonly",
        )
        assert explicit["credential_mode"] == "shared_readonly"
    oracle_value("oracle-production", 'ALTER USER ada IDENTIFIED BY "Synthetic_ada_1"')
    async with mcp(developer()) as call:
        link = await call("request_account_link", connection_id="oracle-production")
        link_account(developer_browser(), link["action"]["url"], "ADA")
        result = await call("execute_query", connection_id="oracle-production", sql=sql)
        assert result["data"]["rows"] == [["ADA"]]


async def test_07_metadata_exploration_and_schema_restrictions() -> None:
    target = {"connection_id": "oracle-develop"}
    async with mcp(developer()) as call:
        schemas = await call("list_schemas", **target)
        assert "ACADEMIC" in json.dumps(schemas) and "SYS" not in json.dumps(schemas["data"])
        tables = await call("list_tables", **target, schema="ACADEMIC")
        assert "STUDENTS" in json.dumps(tables)
        table = await call("describe_table", **target, schema="ACADEMIC", table="STUDENTS")
        rendered = json.dumps(table)
        for expected in ("STUDENTS_PK", "STUDENTS_CODE_UK", "STUDENTS_STATUS_CK", "FULL_NAME"):
            assert expected in rendered, expected
        assert "ENROLLMENTS_STUDENT_IX" in json.dumps(
            await call("describe_table", **target, schema="ACADEMIC", table="ENROLLMENTS")
        )
        assert "ACTIVE_STUDENTS" in json.dumps(
            await call("list_objects", **target, object_type="VIEW", name_pattern="ACTIVE%")
        )
        unit = await call(
            "describe_program_unit", **target, schema="ACADEMIC", name="ENROLLMENT_API"
        )
        assert "CLOSE_STUDENT" in json.dumps(unit)
        ddl = await call(
            "get_object_ddl",
            **target,
            schema="ACADEMIC",
            name="ACTIVE_STUDENTS",
            object_type="VIEW",
        )
        assert ddl["status"] == "success", ddl
        for call_arguments in (
            ("list_tables", {"schema": "ADA"}),
            ("describe_table", {"schema": "ADA", "table": "OUTSIDE"}),
            ("execute_query", {"sql": "SELECT id FROM ada.outside"}),
            ("execute_query", {"sql": "SELECT id FROM outside"}),
        ):
            denied = await call(call_arguments[0], **target, **call_arguments[1])
            assert denied["status"] == "error", (call_arguments, denied)
        plan = await call(
            "explain_query", **target, sql="SELECT code FROM academic.students WHERE id = 1"
        )
        assert plan["status"] == "success" and plan["data"]["executed"] is False, plan


async def test_08_database_comparison() -> None:
    pair = {
        "source_connection_id": "oracle-develop",
        "target_connection_id": "oracle-production",
        "source_schema": "ACADEMIC",
        "target_schema": "ACADEMIC",
    }
    async with mcp(developer()) as call:
        inventory = await call("compare_schemas", **pair, object_types=["TABLE"])
        assert "SCHOLARSHIPS" in json.dumps(inventory), inventory
        assert "SALARIES" not in json.dumps(inventory)
        tables = json.dumps(
            await call("compare_tables", **pair, tables=["STUDENTS", "ENROLLMENTS"])
        )
        for expected in ("EMAIL", "FULL_NAME", "ENROLLMENTS_STUDENT_IX"):
            assert expected in tables, expected
        diff = await call("generate_schema_diff", **pair, tables=["STUDENTS", "ENROLLMENTS"])
        assert diff["status"] == "success", diff
        assert "EMAIL" in json.dumps(diff) and '"executed": false' in json.dumps(diff)
    columns = "SELECT COUNT(*) FROM dba_tab_columns WHERE owner = 'ACADEMIC' AND table_name = "
    assert oracle_value("oracle-production", columns + "'STUDENTS'") == "5"


async def test_09_production_approval_executes_exactly_once() -> None:
    async with mcp(developer()) as call:
        draft = await call(
            "prepare_change",
            connection_id="oracle-production",
            sql="UPDATE academic.students SET status = :status WHERE code = :code",
            binds={"status": "INACTIVE", "code": "S001"},
            justification="Synthetic acceptance scenario",
        )
        assert draft["status"] == "approval_required" and draft["state"] == "draft", draft
        assert draft["impact"]["estimated_rows"] == 1
        request_id = draft["request_id"]
        early = await call("execute_approved_change", request_id=request_id)
        assert early["status"] == "error"
        submitted = await call("request_approval", request_id=request_id)
        assert submitted["state"] == "pending_approval"

        own = developer_browser()
        page = own.portal(f"/requests/{request_id}")
        assert "/decide" not in page.text
        token = re.search(r'name="csrf" value="([^"]+)"', page.text)
        assert token is not None
        self_approval = own.post(
            f"{KEYCLOAK_APP}/portal/requests/{request_id}/decide",
            data={"csrf": token.group(1), "decision": "approve"},
            headers={"Origin": KEYCLOAK_APP},
        )
        assert self_approval.status_code == 403

        approver = Browser()
        page = approver.portal(f"/requests/{request_id}", username="local-approver")
        page = approver.portal(f"/requests/{request_id}")
        assert "UPDATE academic.students" in page.text
        token = re.search(r'name="csrf" value="([^"]+)"', page.text)
        assert token is not None
        forged = approver.post(
            f"{KEYCLOAK_APP}/portal/requests/{request_id}/decide",
            data={"csrf": token.group(1), "decision": "approve"},
            headers={"Origin": "https://attacker.invalid"},
        )
        assert forged.status_code == 403
        page = approver.submit(
            page, {"decision": "approve", "reason": "Synthetic review"}, action="/decide"
        )
        assert "notice=approved" in str(page.url)

        status_sql = "SELECT status FROM academic.students WHERE code = 'S001'"
        assert oracle_value("oracle-production", status_sql) == "ACTIVE"
        results = await asyncio.gather(
            call("execute_approved_change", request_id=request_id),
            call("execute_approved_change", request_id=request_id),
        )
        assert sorted(item["status"] for item in results) == ["error", "success"], results
        assert oracle_value("oracle-production", status_sql) == "INACTIVE"
        replay = await call("execute_approved_change", request_id=request_id)
        assert replay["status"] == "error"
        final = await call("get_change_request", request_id=request_id)
        assert final["state"] == "executed" and final["execution"]["affected_rows"] == 1
    assert "change." in audit_page(f"correlation={final['execution']['correlation_id']}")

    async with mcp(developer()) as call:  # the row ceiling rolls back
        draft = await call(
            "prepare_change",
            connection_id="oracle-develop",
            sql="UPDATE academic.students SET status = 'INACTIVE' WHERE code LIKE 'S%'",
            justification="Must exceed the affected row ceiling",
            max_affected_rows=1,
        )
        await call("request_approval", request_id=draft["request_id"])
        page = developer_browser().portal(f"/requests/{draft['request_id']}")
        developer_browser().submit(page, {"decision": "approve"}, action="/decide")
        failed = await call("execute_approved_change", request_id=draft["request_id"])
        assert failed["status"] == "error", failed
    active = "SELECT COUNT(*) FROM academic.students WHERE status = 'ACTIVE'"
    assert oracle_value("oracle-develop", active) == "2"


async def test_10_revocation_and_reauthentication() -> None:
    sql = "SELECT COUNT(*) AS n FROM academic.students"
    browser = developer_browser()
    async with mcp(developer()) as call:
        assert (await call("execute_query", connection_id="oracle-production", sql=sql))[
            "credential_mode"
        ] == "personal"
        page = browser.portal("/accounts")
        section = page.text.split("Oracle Production (synthetic)")[1]
        binding = re.search(r"/bindings/([0-9a-f-]+)/revoke", section)
        assert binding is not None
        browser.submit(page, {}, action=f"/bindings/{binding.group(1)}/revoke")
        revoked = await call("execute_query", connection_id="oracle-production", sql=sql)
        assert revoked["status"] == "action_required", revoked
        assert revoked["code"] == "ORACLE_CREDENTIAL_REVOKED"
        link_account(browser, revoked["action"]["url"], "ADA")
        restored = await call("execute_query", connection_id="oracle-production", sql=sql)
        assert restored["credential_mode"] == "personal", restored


async def test_11_concurrent_clients_are_isolated() -> None:
    other = authorize(KEYCLOAK_APP, username="local-approver")
    browser = Browser()
    browser.portal(username="local-approver")
    async with mcp(developer()) as first, mcp(other) as second:
        link = await second("request_account_link", connection_id="oracle-develop")
        link_account(browser, link["action"]["url"], "ALAN")
        sql = "SELECT USER AS who, :marker AS marker FROM dual"

        async def many(call: Any, target: str, marker: str) -> set[tuple[str, ...]]:
            found = set()
            for _ in range(8):
                result = await call(
                    "execute_query", connection_id=target, sql=sql, binds={"marker": marker}
                )
                assert result["status"] == "success", result
                assert result["connection_id"] == target
                found.add(tuple(result["data"]["rows"][0]))
            return found

        answers = await asyncio.gather(
            many(first, "oracle-production", "a"),
            many(second, "oracle-develop", "b"),
            many(first, "oracle-develop", "c"),
        )
    assert answers == [{("ADA", "a")}, {("ALAN", "b")}, {("ADA", "c")}]


async def test_12_infrastructure_failures_fail_closed_and_recover() -> None:
    tokens = authorize(KEYCLOAK_APP, username="local-developer")
    sql = "SELECT 1 AS one FROM dual"
    compose("stop", "postgres")
    try:
        wait_ready(KEYCLOAK_APP, status=503)
        assert httpx.get(f"{KEYCLOAK_APP}/healthz").status_code == 200
        async with mcp(tokens) as call:
            denied = await call("execute_query", connection_id="oracle-production", sql=sql)
            assert denied["status"] == "error", denied
            assert "data" not in denied
    finally:
        compose("start", "postgres")
    wait_ready(KEYCLOAK_APP)
    compose("stop", "oracle-production")
    try:
        async with mcp(tokens) as call:
            broken = await call("execute_query", connection_id="oracle-production", sql=sql)
            assert broken["status"] == "error" and broken["retryable"] is True, broken
            healthy = await call("execute_query", connection_id="oracle-develop", sql=sql)
            assert healthy["status"] == "success", healthy
        wait_ready(KEYCLOAK_APP)
    finally:
        compose("start", "oracle-production")
        compose("up", "-d", "--wait", "--no-deps", "oracle-production")
    async with mcp(tokens) as call:
        for _ in range(30):
            recovered = await call("execute_query", connection_id="oracle-production", sql=sql)
            if recovered["status"] == "success":
                break
            await asyncio.sleep(2)
        assert recovered["status"] == "success", recovered


async def test_13_grouped_client_access_and_protected_labels() -> None:
    # Separate OAuth authorizations and transports still represent the same client.
    tokens = [authorize(KEYCLOAK_APP, username="local-developer") for _ in range(4)]
    for token in tokens:
        async with mcp(token) as call:
            result = await call("get_connection", connection_id="oracle-develop")
            assert result["status"] == "success", result
    browser = Browser()
    page = browser.portal("/sessions", username="local-developer")
    if "/portal/sessions" not in str(page.url):
        page = browser.portal("/sessions")
    form = re.search(r'action="(/portal/sessions/clients/[0-9a-f-]+/label)"', page.text)
    assert form is not None
    # One record per database, regardless of the four client authorizations above.
    assert page.text.count("<h3>oracle-mcp</h3>") == 2
    action = form.group(1)
    csrf = browser.post(
        f"{KEYCLOAK_APP}{action}",
        data={"label": "missing-csrf"},
        headers={"Origin": KEYCLOAK_APP},
    )
    assert csrf.status_code == 403
    changed = browser.submit(page, {"label": '<script>alert("label")</script>'}, action=action)
    assert changed.status_code == 200
    assert '<script>alert("label")</script>' not in changed.text
    assert "&lt;script&gt;" in changed.text
    browser.submit(changed, {"label": "Cliente Python"}, action=action)
    other = Browser()
    other_page = other.portal("/sessions", username="local-approver")
    if "/portal/sessions" not in str(other_page.url):
        other_page = other.portal("/sessions")
    token = re.search(r'name="csrf" value="([^"]+)"', other_page.text)
    assert token is not None
    forbidden = other.post(
        f"{KEYCLOAK_APP}{action}",
        data={"label": "forged", "csrf": token.group(1)},
        headers={"Origin": KEYCLOAK_APP},
    )
    assert forbidden.status_code == 404
