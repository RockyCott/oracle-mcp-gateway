"""Form-driven browser and OAuth helpers for the disposable synthetic environment."""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
import shutil
import subprocess
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from fastmcp import Client

ROOT = Path(__file__).resolve().parents[2]
KEYCLOAK_APP = "http://localhost:8011"
ORACLE_APP = "http://localhost:8012"
CALLBACK = "http://127.0.0.1:49152/callback"
SCOPES = "openid oracle:read oracle:change"
ORACLE_PASSWORDS = {"ADA": "Synthetic_ada_1", "ALAN": "Synthetic_alan_1"}


def environment() -> dict[str, str]:
    lines = (ROOT / "infra/keycloak/.env").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


class Browser(httpx.Client):
    """Cookie-keeping client. Browsers treat loopback as secure; httpx must be told."""

    def __init__(self) -> None:
        super().__init__(follow_redirects=True, timeout=40)

    def _relax(self) -> None:
        for cookie in self.cookies.jar:
            cookie.secure = False

    def build_request(self, *args: Any, **kwargs: Any) -> httpx.Request:
        self._relax()
        return super().build_request(*args, **kwargs)

    def _build_redirect_request(
        self, request: httpx.Request, response: httpx.Response
    ) -> httpx.Request:
        self._relax()
        return super()._build_redirect_request(request, response)

    def submit(
        self, page: httpx.Response, data: dict[str, Any], *, action: str = "", follow: bool = True
    ) -> httpx.Response:
        """Submit the page form whose action contains the given fragment."""
        for match in re.finditer(r"<form\b[^>]*>.*?</form>", page.text, re.S):
            form = match.group(0)
            target = html.unescape(_attribute(form, "action") or str(page.url))
            if action and action not in target:
                continue
            fields = {
                html.unescape(_attribute(tag, "name") or ""): html.unescape(
                    _attribute(tag, "value") or ""
                )
                for tag in re.findall(r"<input\b[^>]*type=\"hidden\"[^>]*>", form)
            }
            return self.post(
                page.url.join(target),
                data={**fields, **data},
                headers={"Origin": f"{page.url.scheme}://{page.url.netloc.decode()}"},
                follow_redirects=follow,
            )
        raise AssertionError(f"form {action!r} not found at {page.url}: {page.text[:400]}")

    def keycloak_login(self, page: httpx.Response, username: str, *, follow: bool = True) -> Any:
        return self.submit(
            page,
            {"username": username, "password": environment()["LOCAL_USER_PASSWORD"]},
            action="login-actions/authenticate",
            follow=follow,
        )

    def portal(self, path: str = "", *, username: str = "", base: str = KEYCLOAK_APP) -> Any:
        page = self.get(f"{base}/portal{path}")
        if "kc-form-login" in page.text:
            page = self.keycloak_login(page, username)
        return page


def _attribute(tag: str, name: str) -> str | None:
    match = re.search(rf'\b{name}="([^"]*)"', tag)
    return match.group(1) if match else None


@dataclass
class Tokens:
    base: str
    access: str
    refresh: str
    client_id: str
    token_endpoint: str
    redirects: list[str] = field(default_factory=list)


def authorize(base: str, *, username: str, scopes: str = SCOPES) -> Tokens:
    """Complete discovery, registration, Authorization Code and PKCE like an MCP client."""
    browser = Browser()
    challenge = browser.post(f"{base}/mcp", json={})
    assert challenge.status_code == 401
    metadata_url = re.search(r'resource_metadata="([^"]+)"', challenge.headers["www-authenticate"])
    assert metadata_url is not None
    resource = browser.get(metadata_url.group(1)).json()
    issuer = resource["authorization_servers"][0].rstrip("/")
    if "/realms/" in issuer:
        server = browser.get(f"{issuer}/.well-known/openid-configuration").json()
        client_id = "oracle-mcp"
    else:
        server = browser.get(f"{issuer}/.well-known/oauth-authorization-server").json()
        registration = browser.post(
            server["registration_endpoint"],
            json={
                "client_name": "synthetic e2e client",
                "redirect_uris": [CALLBACK],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
            },
        )
        assert registration.status_code == 201, registration.text
        client_id = registration.json()["client_id"]
    verifier = secrets.token_urlsafe(64)
    state = secrets.token_urlsafe(16)
    digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    page = browser.get(
        f"{server['authorization_endpoint']}?"
        + urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": CALLBACK,
                "scope": scopes,
                "state": state,
                "code_challenge": digest.rstrip(b"=").decode(),
                "code_challenge_method": "S256",
                "resource": resource["resource"],
            }
        )
    )
    if "/realms/" in issuer:
        answer = browser.keycloak_login(page, username, follow=False)
    else:
        answer = browser.submit(
            page,
            {
                "connection_id": "oracle-develop",
                "username": username,
                "password": ORACLE_PASSWORDS[username],
            },
            follow=False,
        )
    location = answer.headers.get("location", "")
    assert location.startswith(CALLBACK), (answer.status_code, answer.text[:500])
    query = parse_qs(urlparse(location).query)
    assert query["state"] == [state]
    exchange = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": query["code"][0],
        "redirect_uri": CALLBACK,
        "code_verifier": verifier,
    }
    token = browser.post(server["token_endpoint"], data=exchange)
    assert token.status_code == 200, token.text
    body = token.json()
    return Tokens(
        base, body["access_token"], body["refresh_token"], client_id, server["token_endpoint"]
    )


@asynccontextmanager
async def mcp(tokens: Tokens) -> Any:
    async with Client(f"{tokens.base}/mcp", auth=tokens.access, timeout=60) as client:

        async def call(tool: str, **arguments: Any) -> dict[str, Any]:
            result = await client.call_tool(tool, arguments, raise_on_error=False)
            assert result.structured_content is not None, result
            return result.structured_content

        call.client = client  # type: ignore[attr-defined]
        yield call


def link_account(
    browser: Browser, url: str, username: str, *, keycloak_user: str = "", base: str = KEYCLOAK_APP
) -> Any:
    page = browser.get(url)
    if "kc-form-login" in page.text:
        page = browser.keycloak_login(page, keycloak_user)
    return browser.submit(
        page,
        {
            "username": username,
            "password": ORACLE_PASSWORDS.get(username, "wrong"),
            "persistence_mode": "persisted",
        },
        action="/link",
    )


def compose(*arguments: str) -> str:
    docker = shutil.which("docker")
    assert docker is not None
    return subprocess.run(  # noqa: S603
        [
            docker, "compose", "--env-file", str(ROOT / "infra/keycloak/.env"),
            "-f", str(ROOT / "infra/testing/compose.yaml"), *arguments,
        ],
        check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip


def wait_ready(base: str, *, status: int = 200, seconds: int = 120) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"{base}/readyz", timeout=10).status_code == status:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise AssertionError(f"{base} never answered {status}")


def oracle_value(service: str, sql: str) -> str:
    """Read synthetic data as the container administrator, outside the application."""
    script = f"SET HEADING OFF FEEDBACK OFF PAGESIZE 0\n{sql};\nEXIT\n"
    docker = shutil.which("docker")
    assert docker is not None
    return subprocess.run(  # noqa: S603
        [
            docker, "compose", "--env-file", str(ROOT / "infra/keycloak/.env"),
            "-f", str(ROOT / "infra/testing/compose.yaml"), "exec", "-T", service,
            "sqlplus", "-s", "system/Synthetic_admin_1@localhost/FREEPDB1",
        ],
        input=script, check=True, capture_output=True, text=True,
    ).stdout.strip()  # fmt: skip
