# FastMCP modernization report

Reviewed December 6, 2026.

## Summary

The gateway now serves a target-capabilities resource and three packaged
Agent Skills. Each target read uses the gateway's existing identity,
role, and policy checks. The personal quickstart generates settings without
installing Python packages, includes a bearer smoke client, and waits for
PostgreSQL and registry readiness before declaring the app healthy.

## Baseline and architecture

The baseline at `0b23821` used FastMCP 4.2.6 and the MCP Python SDK 2.3.0.
It registered 28 tools, one prompt, one policy resource, a browser portal,
and a durable SQL change workflow. Oracle-backed OAuth, Keycloak OAuth,
and a loopback bearer were already supported.

FastAPI publishes the portal, browser authentication, and health checks.
FastMCP serves Streamable HTTP and dispatches tools. The application
resolves the authenticated principal and registered target, then applies
scopes, roles, connection policy, and credential mode. The Oracle adapter
opens a bounded pool using the resolved credential. PostgreSQL stores
identity and application state, encrypted credential bindings, change
records, and audit. Oracle supplies the metadata and query data. The
application maintains one worker because its Oracle pools, rate limiter,
and legacy transport sessions are process-local.
[Configuration and operations](operations.md)

The latest stable versions verified were FastMCP **4.2.7**, MCP Python SDK
**2.3.0**, and MCP specification **2026-07-28**. FastMCP 4.2.7 was published
December 4. The gateway now pins it and keeps the SDK 2.3.0 lock. The
2026 revision uses per-request capabilities and supports earlier clients
through the SDK's compatibility path. It also moves Tasks to a negotiated
extension and supplies a separate notification stream.
[FastMCP on PyPI](https://pypi.org/project/fastmcp/) · [4.2.7 release](https://github.com/PrefectHQ/fastmcp/releases/tag/v4.2.7) · [FastMCP migration notes](https://gofastmcp.com/docs/getting-started/upgrading/from-fastmcp-4-1) · [SDK 2.3.0 release](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.3.0) · [MCP changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)

## Capability decisions

| Area | Decision | Rationale, cost, and compatibility |
| --- | --- | --- |
| Agent Skills | IMPLEMENT | Ship three fixed, versioned skill directories for schema work, bounded reads, and change review. `SkillsDirectoryProvider` serves ordinary resources plus negotiated discovery. Package and manifest providers would help if the content came from a separately managed package or catalog. The gateway can ship and test its own trusted files at release time. [Agent Skills](https://agentskills.io/specification) · [FastMCP Skills](https://gofastmcp.com/docs/servers/skills) · [Upstream provider tests](https://github.com/PrefectHQ/fastmcp/blob/v4.2.7/tests/skills/test_directory_provider.py) |
| Elicitation and request state | DEFER | Form elicitation could collect non-sensitive filters. URL elicitation could guide compatible clients to linking. Signed or encrypted carried state can resume a request, but the existing portal already has its own actor, CSRF, expiration, and approval checks. Tool results return browser URLs today. [Elicitation](https://gofastmcp.com/docs/servers/elicitation) |
| Persistent work context | DEFER | Keep explicit connection IDs on database actions. A mutable last-used target risks executing on the wrong environment. Use existing account, session, request IDs, and `list_my_requests` for recovery. Any future saved investigation needs ownership, expiration, and dependency checks before use. |
| Background tasks | DEFER | The MCP Tasks extension defines polling, input updates, and cancellation. FastMCP's `task=True` integrates Docket, with a durable backend and workers for distributed execution. Initial workloads are bounded. Revisit a metadata-only comparison after measuring latency and designing authorization rechecks, limits, and safe cancellation. Never serialize Oracle credentials into a task. [MCP Tasks](https://modelcontextprotocol.io/extensions/tasks/overview) · [FastMCP background tasks](https://gofastmcp.com/docs/servers/tasks) |
| Protocol extensions | IMPLEMENT | Use the provider's official Skills extension. `add_extension()` is available for explicit registration. No custom methods are needed for connection policy or change status. [MCP extensions](https://modelcontextprotocol.io/extensions/overview) · [FastMCP extension API](https://gofastmcp.com/docs/servers/extensions) |
| Subscriptions and events | DEFER | `subscriptions/listen` delivers negotiated protocol notifications. It does not replace durable approval state or a business event feed. FastMCP Events is a separate opt-in feature with additional client and delivery requirements. Use the portal and status tools for change updates. [Protocol changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) · [FastMCP Events](https://gofastmcp.com/docs/servers/events) |
| Observability | IMPROVE_EXISTING | Document correlation IDs, PostgreSQL audit, and bearer-protected metrics. UsageMiddleware would require an OpenTelemetry meter provider to export data and a policy for identities and labels. Continue using the existing metrics while optional exporters have no deployment requirement. [FastMCP telemetry](https://gofastmcp.com/docs/servers/telemetry) |
| Dependency injection | IMPROVE_EXISTING | Reuse one target capability function across the tool and resource. Keep current principal, registry, credentials, connection lifecycle, and SQL policy in application services. FastMCP `Depends` and `CallArgument` support typed per-call injection. A broader conversion would carry compatibility and test cost for little benefit. [Dependency injection](https://gofastmcp.com/docs/servers/dependency-injection) |
| Protocol negotiation | IMPROVE_EXISTING | Preserve the current and legacy Streamable HTTP paths. Separate the application's durable OAuth and portal sessions from transport state. The repository does not expose a separate STDIO server. [SDK protocol versions](https://py.sdk.modelcontextprotocol.io/protocol-versions/) · [Client compatibility](clients.md#compatibility-and-verification) |
| MCP Apps | DEFER | A sandboxed read-only schema or comparison UI is a possible follow-up. The secure browser portal already covers credentials, sessions, audit, and approval. A UI cannot inherit or store database credentials from the model's context. [MCP Apps extension](https://modelcontextprotocol.io/extensions/apps/overview) |
| Resources and templates | IMPLEMENT | Add `oracle://connections/{connection_id}/capabilities` using the same policy as `get_connection`. The catalog advertises a template, not target instances. Each read returns one bounded record and rechecks access. Keep row data out of persistent resources and defer metadata caching until per-user and credential-version isolation is justified. [Resources and templates](https://gofastmcp.com/docs/servers/resources) |
| Prompts and argument completion | DEFER | Keep the existing `explore_database` prompt. Skills and tools guide schema discovery. Autocomplete for database objects would need authorized target and schema lookups and a query budget for each request. [Argument completion](https://gofastmcp.com/docs/servers/completions.md) |
| Tool metadata and structured results | IMPROVE_EXISTING | Retain explicit targets, machine-readable failures, annotations, and bounded reads. Reuse the structured capabilities result for resource consumers. Treat read-only annotations as hints while enforcing server policy and Oracle grants. [MCP tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) |
| Authentication and authorization | IMPROVE_EXISTING | Keep existing security boundaries: local verifier, Oracle-backed authorization and refresh, Keycloak JWT verification, and browser-only review. The attached PostgreSQL records and Oracle grants remain authoritative. DCR and CIMD concern client registration. Identity Assertion and machine-to-machine token exchange would need distinct account and delegation policies. [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) |
| Providers and composition | IMPLEMENT | Register the packaged skills provider at the existing server entry point. Keep one gateway and an explicit target registry. Proxies, dynamic visibility transforms, and mounts would add lifecycle or authorization complexity without reducing the current tool surface. [Providers](https://gofastmcp.com/docs/servers/providers/overview) · [Middleware](https://gofastmcp.com/docs/servers/middleware) |

## Implemented behavior and security

- The [MCP server](../src/oracle_mcp/presentation/mcp_server.py) shares
  target capabilities between `get_connection` and the new resource.
  It checks identity, target enablement, and metadata permission per read,
  observes authorized client access, and excludes host, service, DSN and
  credentials. Resource lookup uses a generic unavailable error for
  missing or denied targets. The existing tool is the fallback for clients
  that do not read resources. [Usage](usage.md#discover-a-schema)
- The [skills](../src/oracle_mcp/skills) ship with the wheel and image.
  They are guidance for existing tools and contain no runtime inputs.
  The Skills extension advertises manifests, and ordinary resource
  reads work for clients without discovery. The resource policy and
  browser approval controls still apply. [Upstream retrieval tests](https://github.com/PrefectHQ/fastmcp/blob/v4.2.7/tests/skills/test_read_skill.py)
- The personal client receives only a separate bearer. Operational secrets
  remain in environment settings or mounted files. The bootstrap generates
  keys with the system CSPRNG, preserves existing values, and keeps private
  files out of version control. The Compose health check now waits for state
  and registry synchronization.
- The existing SQL parser checks, authorized schema and object policy,
  native Oracle grants, read-only transactions, request fingerprint,
  reviewer separation, reserved execution, and audit persistence remain
  the controls for reads and changes. The production server still rejects
  production execution. For unknown outcomes, reconcile with Oracle before
  attempting a replacement. [Change workflow](usage.md#review-a-change)

Review covered target scoping, role and scope intersection, token and
credential handling, read bounds, browser controls, and changes to
rediscovery paths. Production service and proxy configurations were outside
the review's test environment. Oracle listener reachability and grants
remain deployment-specific. Treat schema comments, source, and row values
as untrusted data.

## Infrastructure and migration

The dependency update adds no service, migration, or credential format
change. Existing gateway secrets and the PostgreSQL schema remain usable.
`--auth-provider` chooses the mode on fresh bootstrap. Existing `.env`
files are kept and must be updated explicitly to switch modes.
`ORACLE_MCP_ACCESS_TOKEN` is a client-side setting for the optional
`--bearer` flag. Use the new app readiness check when deciding whether
the service can receive requests.

## Verification

| Check | Result |
| --- | --- |
| Baseline | 203 default-suite tests and 43 disposable PostgreSQL integration tests passed. Ruff and mypy passed. |
| Updated | 205 default-suite tests and 44 PostgreSQL integration tests passed. Ruff and mypy passed. The default suite excludes tests requiring the disposable stacks. |
| Synthetic acceptance | 13 scenarios passed against Oracle Free, Keycloak, and PostgreSQL, covering direct Oracle OAuth, browser account linking, separation of approval duties, replay, and multiple clients. |
| Personal setup | Isolated Compose stack started without Keycloak. The bundled bearer CLI listed one target and read `SELECT 1 AS HEALTH_CHECK FROM DUAL`. |
| Dependencies and builds | Baseline and updated images built. The PyPI audit of locked runtime dependencies found no known vulnerabilities. |
| Deployment examples | Local Keycloak, synthetic, base production, and dedicated proxy Compose settings resolved. The documented Nginx configuration passed `nginx -t` with a test certificate. |
| Interoperability | FastMCP and raw HTTP tests cover discovery, skill files, and allow/deny cases. Python SDK 2.3.0 also initialized over legacy HTTP and read a scoped capability resource using bearer auth. Hosted client claims are documentation-based. |
| Outside the test environment | Real production targets, public TLS routing, and hosted client sign-ins. |

## Inventory and commits

| Capability | Before | After |
| --- | ---: | ---: |
| Tools | 28 | 28 |
| Prompts | 1 | 1 |
| Discoverable static resources | 1 | 8, including skill entries, manifests, and one reference |
| Resource templates | 0 | 1 |
| Agent Skills | 0 | 3 |
| Change workflows | 1 | 1 |
| MCP Apps, distributed MCP Tasks, and app event types | 0 | 0 |
| Enabled product extensions | 0 | 1 official Skills extension |

The existing HTTP security middleware and asynchronous maintenance loop
remain part of the application. The branch is `codex/fastmcp-modernization`.
Runtime commits are `7ccf850` (FastMCP), `3303abe` (local bootstrap, smoke
client, readiness), and `fc65c04` (capabilities resource and skills). The
documentation commit covers installation, users, target and portal operations,
client compatibility, and release decisions.
