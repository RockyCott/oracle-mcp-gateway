import pytest
from fastapi.testclient import TestClient

from oracle_mcp.config.settings import Settings
from oracle_mcp.main import create_app
from oracle_mcp.presentation.web.context import WebContext


def test_health_and_readiness_are_minimal() -> None:
    app = create_app(Settings(environment="test", _env_file=None))
    with TestClient(app) as client:
        health = client.get("/healthz")
        ready = client.get("/readyz")
    assert health.json() == {"status": "ok"}
    assert ready.json() == {"status": "ready", "registered_connections": 1}
    assert "x-correlation-id" in health.headers
    assert health.headers["x-content-type-options"] == "nosniff"


def test_mcp_requires_authentication() -> None:
    app = create_app(Settings(environment="test", _env_file=None))
    with TestClient(app) as client:
        response = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"Accept": "application/json, text/event-stream"},
        )
    assert response.status_code == 401


def test_protected_resource_metadata_is_published_at_rfc_path() -> None:
    app = create_app(Settings(environment="test", _env_file=None))
    with TestClient(app) as client:
        response = client.get("/.well-known/oauth-protected-resource/mcp")
    assert response.status_code == 200
    assert response.json() == {
        "resource": "http://localhost:8000/mcp",
        "authorization_servers": ["http://localhost:8080/realms/oracle-mcp"],
        "scopes_supported": ["openid", "oracle:read", "oracle:change"],
        "bearer_methods_supported": ["header"],
        "resource_name": "Oracle MCP",
    }


def test_oracle_mode_starts_without_keycloak_and_publishes_authorization_server() -> None:
    app = create_app(
        Settings(
            environment="test",
            auth_provider="oracle",
            web_session_secret="synthetic-session-secret-0123456789",
            _env_file=None,
        )
    )
    with TestClient(app) as client:
        metadata = client.get("/.well-known/oauth-authorization-server")
        protected = client.get("/.well-known/oauth-protected-resource/mcp")
    assert metadata.status_code == 200
    assert metadata.json()["authorization_endpoint"] == "http://localhost:8000/authorize"
    assert metadata.json()["code_challenge_methods_supported"] == ["S256"]
    assert protected.status_code == 200
    assert protected.json()["authorization_servers"] == ["http://localhost:8000/"]


def client(**overrides: object) -> TestClient:
    return TestClient(
        create_app(Settings(environment="test", _env_file=None, **overrides)),
        base_url="http://localhost:8000",
        follow_redirects=False,
    )


def test_portal_redirects_to_login_and_sets_security_headers() -> None:
    with client() as http:
        response = http.get("/portal/admin")
        landing = http.get("/")
    assert response.status_code == 303
    assert response.headers["location"] == "/auth/login?next=/portal/admin"
    assert "form-action 'self';" in landing.headers["content-security-policy"]
    assert landing.headers["cache-control"].startswith("no-store")
    assert landing.headers["x-frame-options"] == "DENY"


def test_browser_posts_require_same_origin_and_json_is_never_echoed() -> None:
    with client() as http:
        missing = http.post("/portal/requests/not-a-uuid/decide", data={"password": "p4ss-echo"})
        forged = http.post("/auth/logout", headers={"Origin": "https://attacker.invalid"})
    assert "p4ss-echo" not in missing.text
    assert missing.status_code in {403, 422}
    assert forged.status_code == 403


def test_untrusted_host_oversized_bodies_and_metrics_are_rejected() -> None:
    with client(max_request_bytes=10_000, metrics_token="synthetic-token") as http:
        assert http.get("/healthz", headers={"Host": "evil.invalid"}).status_code == 400
        assert http.post("/mcp", content=b"x" * 10_001).status_code == 413
        assert http.get("/metrics").status_code == 404
        allowed = http.get("/metrics", headers={"Authorization": "Bearer synthetic-token"})
        assert allowed.status_code == 200 and "oracle_pools" in allowed.text


def test_metrics_stay_hidden_without_a_configured_token() -> None:
    with client() as http:
        assert http.get("/metrics", headers={"Authorization": "Bearer "}).status_code == 404


def test_rate_limit_returns_retry_after() -> None:
    with client(rate_limit=3) as http:
        codes = [http.get("/").status_code for _ in range(5)]
        health = http.get("/healthz")
    assert codes == [200, 200, 200, 429, 429]
    assert health.status_code == 200


def test_cors_never_allows_credentials_and_supports_session_deletion() -> None:
    with client(allowed_origins=["https://client.example"]) as http:
        preflight = http.options(
            "/mcp",
            headers={
                "Origin": "https://client.example",
                "Access-Control-Request-Method": "DELETE",
                "Access-Control-Request-Headers": "authorization,mcp-session-id",
            },
        )
        foreign = http.options(
            "/mcp",
            headers={
                "Origin": "https://attacker.invalid",
                "Access-Control-Request-Method": "POST",
            },
        )
    assert preflight.status_code == 200
    assert "access-control-allow-credentials" not in preflight.headers
    assert "access-control-allow-origin" not in foreign.headers


def test_pages_render_in_english() -> None:
    with client() as http:
        http.cookies.set("oracle_mcp_lang", "en")
        english = http.get("/").text
    assert 'lang="en"' in english and "Open the portal" in english


@pytest.mark.parametrize(
    "value",
    ["https://evil.example", "//evil.example", "/portal//evil", "/auth/logout", "/portal\\x", ""],
)
def test_return_targets_never_leave_the_portal(value: str) -> None:
    assert WebContext.safe_next(value) == "/portal"
    assert WebContext.safe_next("/portal/requests") == "/portal/requests"
