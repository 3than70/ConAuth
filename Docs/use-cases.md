# Use cases

ConAuth does not provide the MCP server. It exposes and protects an MCP server the operator already runs.

The operator lists that server in `conauth.yaml` as a stdio command or an HTTP upstream. ConAuth then publishes it at `/mcp/{server_id}` over Streamable HTTP and puts the built-in OAuth 2.1 server in front. Claude, ChatGPT, Gemini, and Grok can connect to that URL. There is no external identity provider: no Keycloak, Authentik, or Auth0.

The bundled `conauth.demo_mcp` process (`echo`, `add`, `ping`) is a quickstart fixture. It is not a general MCP product. Real deployments replace it with the operator's own servers. See [mcp-bridge.md](mcp-bridge.md), [oauth.md](oauth.md), and [deployment.md](deployment.md).

Public AI clients need HTTPS on a reachable hostname, for example `https://conauth.example.com/mcp/{server_id}`. Local HTTP is only for the non-production quickstart.

## Local project files from Claude

A developer already runs a filesystem MCP server against a project directory, for example the official filesystem server pointed at a mounted tree such as `/data`. That server speaks stdio. Claude's custom connectors expect a remote Streamable HTTP URL with OAuth.

ConAuth starts the stdio process, keeps it running, and publishes `https://conauth.example.com/mcp/files`. In Claude the operator adds that URL as a custom connector, chooses OAuth, signs in with the ConAuth admin password, and approves access. Claude can then call the tools that filesystem server already exposes, such as listing or reading files in the allowed tree.

The MCP server still decides which paths it will serve. ConAuth does not add file tools of its own. Tokens are bound to that one `/mcp/files` resource. The admin dashboard can revoke the Claude client or an active session.

## Small team notes server

A small team already runs a notes MCP server: either a stdio process on the ConAuth host, or an HTTP MCP endpoint on loopback or HTTPS. They want teammates to use those notes tools from Claude or ChatGPT without standing up a separate identity provider.

The operator adds the notes server to `conauth.yaml`, for example as server id `notes`, and deploys ConAuth behind HTTPS. Each person adds `https://conauth.example.com/mcp/notes` in their AI client and completes the ConAuth login and consent screen. ConAuth checks the OAuth token, then talks to the notes server with its own process or configured upstream headers. The caller's token is not forwarded.

Consent uses the ConAuth admin password. That is operator-controlled access for a small team, not per-user accounts. The `/admin` dashboard shows registered clients, active sessions, and an audit log of tool calls (time, client, server, tool, latency, status). Revoking a client or session cuts off that access without stopping the notes server itself.

## Trying an MCP tool from ChatGPT

Someone already has an MCP server and wants to try one of its tools from ChatGPT. Custom MCP servers in ChatGPT need a public HTTPS MCP URL and OAuth. They should not have to install Keycloak, Authentik, or Auth0 just to complete that handshake.

ConAuth supplies the missing remote URL and authorization server. After HTTPS is in place, the operator adds the ChatGPT custom MCP server, enters for example `https://conauth.example.com/mcp/demo` or the URL of a real server they configured, chooses OAuth, and completes ConAuth login and consent. ChatGPT can register with CIMD or Dynamic Client Registration. ConAuth advertises `offline_access` and issues rotating refresh tokens, which ChatGPT needs.

The same pattern works with the demo server for a first connection, then with any stdio or HTTP MCP server the operator already runs. ChatGPT custom MCP servers are available on ChatGPT Business, Enterprise, and Edu. Connection steps are in the root [README.md](../README.md).

## What these cases have in common

- The operator already has the MCP server and its tools.
- ConAuth publishes that server remotely and requires OAuth 2.1 with PKCE.
- Login and consent stay inside ConAuth. No external identity provider is required.
- Each token is valid for one `/mcp/{server_id}` resource.
- The bridge forwards `initialize`, `ping`, `tools/list`, and `tools/call`. It does not implement MCP resources, prompts, or sampling.

## Later idea

Providing a built-in MCP server could be a later idea, separate from the bridge. The current product is the bridge and the OAuth protection around servers the operator already runs.
