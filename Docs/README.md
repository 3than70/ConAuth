# ConAuth documentation

This folder describes the code on the current branch. Start here, then open the page that matches the question.

| Document | What it covers |
| --- | --- |
| [use-cases.md](use-cases.md) | Practical cases where ConAuth exposes and protects an existing MCP server |
| [architecture.md](architecture.md) | Process layout, request path, storage, and file map |
| [oauth.md](oauth.md) | Built-in OAuth 2.1 server, discovery, DCR, CIMD, tokens |
| [mcp-bridge.md](mcp-bridge.md) | stdio and HTTP upstreams, Streamable HTTP, sessions |
| [admin.md](admin.md) | Login, consent, `/admin` dashboard, audit log |
| [deployment.md](deployment.md) | Local run, Docker Compose, Caddy, environment variables |
| [status.md](status.md) | What works, CI, known limits, next steps |

The root [README.md](../README.md) is the install and client-connection guide. These pages explain how the implementation actually behaves.

When the project changes, update the matching page and [status.md](status.md) in the same change.
