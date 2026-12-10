# Connect an MCP client

Use **Streamable HTTP** with the full URL, such as
`http://localhost:8010/mcp` or `https://oracle-mcp.example.com/mcp`.
Keep the browser portal URL separate. A cloud-hosted client must be able to
reach your HTTPS gateway and OAuth issuer.

| Mode | What to provide |
| --- | --- |
| `local` | The generated local access key in `Authorization: Bearer <token>`. Save it in the client's connection settings. Link database accounts in the local portal. |
| `oracle` | OAuth with a client that can register dynamically or is already registered with this gateway. Authorize it once and keep its saved connection. |
| `keycloak` | OAuth through a client registered for your realm. Provide its exact callback and link your Oracle account in the portal. |

Run `get_current_identity`, `list_connections`, and a bounded read before
trying any change workflow. [First query](getting-started.md#verify-the-mcp-and-the-oracle-login)

Reuse the same saved MCP connection in new chats. A missing or expired
Oracle account can be updated in the portal while your assistant
connection stays configured. [Sign-in duration](authentication.md#how-long-access-lasts)

## Codex CLI and local Codex hosts

For personal mode, export `ORACLE_MCP_ACCESS_TOKEN` before starting the
local client process and add the entry below to your Codex MCP configuration.

```toml
[mcp_servers.oracle]
url = "http://localhost:8010/mcp"
bearer_token_env_var = "ORACLE_MCP_ACCESS_TOKEN"
```

To use OAuth, configure the HTTPS URL and run `codex mcp login oracle`
when supported by your configured OAuth registration. To use the
gateway's Oracle-backed dynamic registration locally, keep the loopback
URL and omit the bearer setting. In the desktop MCP settings, choose
Streamable HTTP and authenticate on that local host. Cloud-run chats
require an endpoint reachable from the cloud. [Codex MCP setup](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

## Claude Code

For OAuth, register the HTTP endpoint and sign in with `/mcp` in Claude
Code. Register the actual callback from Claude Code in your realm.

```bash
claude mcp add --transport http oracle https://oracle-mcp.example.com/mcp
```

For personal use, add an HTTP entry to `.mcp.json` and expand the token
using the configuration below.

```json
{
  "mcpServers": {
    "oracle": {
      "type": "http",
      "url": "http://localhost:8010/mcp",
      "headers": {"Authorization": "Bearer ${ORACLE_MCP_ACCESS_TOKEN}"}
    }
  }
}
```

[Claude Code MCP documentation](https://code.claude.com/docs/en/mcp)

## Hosted and other clients

- **ChatGPT web.** Add a custom MCP server using the public HTTPS
  endpoint and OAuth. If providing static credentials, enter the registered
  client's ID and secret when required. Allow the exact callback shown
  for your connection. Check the host's OAuth discovery, audience and
  resource requirements for your realm. [ChatGPT setup](https://developers.openai.com/api/docs/guides/custom-mcp-server) · [OAuth requirements](https://developers.openai.com/plugins/build/auth)
- **Claude web or Desktop remote connector.** Add the public endpoint
  in the connector settings. With a predefined OAuth client, register
  `https://claude.ai/api/mcp/auth_callback`. [Claude remote connectors](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)
- **VS Code.** Add an HTTP server in the MCP settings. Set the URL and
  OAuth registration or an Authorization header sourced from a secret.
  [VS Code MCP settings](https://code.visualstudio.com/docs/agent-customization/mcp-servers)
- **Gemini CLI.** Set `httpUrl` under `mcpServers` and configure OAuth
  or `headers.Authorization` using your client's secret configuration.
  [Gemini CLI MCP settings](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md)
- **OpenCode.** Add a remote server and configure OAuth or an
  Authorization header according to its version. [OpenCode MCP settings](https://opencode.ai/docs/mcp-servers/)
- **MCP Inspector.** Select Streamable HTTP and supply the endpoint and
  authentication. Use the Tools, Resources, and Prompts tabs to see what
  the running gateway advertises. [MCP Inspector](https://modelcontextprotocol.io/docs/tools/inspector)

## Compatibility and verification

**NATIVE_SUPPORT** means the linked client documentation or the local
tests cover that feature. **FALLBACK_AVAILABLE** means you can use another
supported path. **PARTIAL_SUPPORT** means support is limited to a mode or
SDK layer. **NOT_VERIFIED** means this project did not confirm that behavior.
**UNSUPPORTED** applies to a feature the server does not offer.

| Client | Streamable HTTP, tools, OAuth | Resources or prompts | Remote skills | Verification |
| --- | --- | --- | --- | --- |
| FastMCP Python 4.2.7 | NATIVE_SUPPORT | NATIVE_SUPPORT | NATIVE_SUPPORT with `SkillsClientExtension()` | Local protocol and synthetic container tests. |
| Official Python SDK 2.3.0 | NATIVE_SUPPORT at SDK level | NATIVE_SUPPORT at SDK level | PARTIAL_SUPPORT via resource reads | Verified legacy HTTP initialization, tool discovery, and an authenticated capability-resource read. [SDK](https://py.sdk.modelcontextprotocol.io/) |
| Claude Code | NATIVE_SUPPORT | NATIVE_SUPPORT documented | NATIVE_SUPPORT documented in current releases | Documentation reviewed. Sign-in depends on the client's OAuth registration. |
| Claude remote connectors, including Desktop | NATIVE_SUPPORT for documented hosted OAuth and tools | NOT_VERIFIED | FALLBACK_AVAILABLE via tools and usage guide | Documentation reviewed. |
| ChatGPT web | NATIVE_SUPPORT for documented hosted OAuth and tools | NOT_VERIFIED for ordinary resources or prompts | FALLBACK_AVAILABLE via tools and usage guide | Documentation reviewed. |
| Codex CLI and local desktop/IDE host | NATIVE_SUPPORT for HTTP, bearer, and OAuth | NOT_VERIFIED here | FALLBACK_AVAILABLE via tools or an installed skill copy | Documentation reviewed. |
| VS Code | NATIVE_SUPPORT documented | NATIVE_SUPPORT documented | FALLBACK_AVAILABLE via tools or resource reads | Documentation reviewed. |
| Gemini CLI | NATIVE_SUPPORT documented | PARTIAL_SUPPORT based on documented tool and prompt integration | FALLBACK_AVAILABLE via tools | Documentation reviewed. |
| OpenCode | NATIVE_SUPPORT documented | PARTIAL_SUPPORT based on available features and version | FALLBACK_AVAILABLE via tools | Documentation reviewed. |
| MCP Inspector | NATIVE_SUPPORT for documented inspection of HTTP servers | NATIVE_SUPPORT for inspection | FALLBACK_AVAILABLE via reading `skill://` resources | Documentation reviewed. |

Tool results include a structured response. UI display of that response
depends on the host. Skills use extension negotiation on the current
protocol; the ordinary tools and resources also work with legacy
handshake clients. Browser linking and approvals work from returned
URLs. Elicitation, background tasks, application subscriptions, MCP Apps,
and custom argument completion are unsupported by this gateway release.
[Protocol changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) · [Extension client matrix](https://modelcontextprotocol.io/extensions/client-matrix)
