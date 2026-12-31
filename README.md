# ConAuth

ConAuth is a lightweight, self-hostable bridge that turns any local MCP server (stdio or HTTP) into a remote MCP endpoint (Streamable HTTP) secured by OAuth 2.1. Claude, ChatGPT, Gemini, and Grok can connect to it directly. There is no external identity provider: no Keycloak, Authentik, or Auth0.

```
 AI client (Claude / ChatGPT / Gemini / Grok)
        │  HTTPS + OAuth 2.1 (PKCE, DCR/CIMD)
        ▼
 ┌─────────────────────────────────────────┐
 │                 ConAuth                 │
 │  /.well-known  /authorize  /token       │
 │  /register     /admin      /mcp/{id}    │
 └───────────────┬─────────────┬───────────┘
                 │             │
        stdio subprocess    HTTP upstream
        (supervised)        (proxied)
                 │             │
                 ▼             ▼
           local MCP        remote MCP
```

## 60-second quickstart

Requirements: Docker and Docker Compose.

```bash
git clone https://github.com/Than70/Conauth.git
cd Conauth
cp .env.example .env
cp conauth.example.yaml conauth.yaml
./scripts/generate-env.sh
docker compose up -d
```

The local quickstart sets `CONAUTH_NON_PRODUCTION=true` and serves HTTP on localhost. The demo MCP server is then available at `http://localhost:8080/mcp/demo`. Open `http://localhost:8080/admin` and sign in with the admin password.

For a public HTTPS hostname, put Caddy (or any reverse proxy) in front, set `CONAUTH_NON_PRODUCTION=false`, and use an `https://` public URL. See [Caddyfile.example](Caddyfile.example). Claude requires HTTPS on port 443. Do not publish port 8080 without TLS in front.

### Local Python install

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
cp conauth.example.yaml conauth.yaml
export $(grep -v '^#' .env | xargs)
python -m conauth
```

## Configuration

`conauth.yaml` declares upstream MCP servers.

```yaml
mcp_servers:
  demo:
    command: python3
    args: ["-m", "conauth.demo_mcp"]
    env: {}

  filesystem:
    command: npx
    args: ["-y", "@modelcontextprotocol/server-filesystem", "/data"]
    env:
      EXAMPLE_TOKEN: "${EXAMPLE_TOKEN}"

  remote:
    url: http://127.0.0.1:9000/mcp
    headers:
      Authorization: "Bearer ${UPSTREAM_TOKEN}"
```

Each server is exposed at `POST /mcp/{server_id}` using MCP Streamable HTTP (JSON-RPC 2.0, with optional `text/event-stream` responses).

stdio processes are supervised: ConAuth starts them, restarts them after a crash, and gives each subprocess a reduced environment (`PATH`, locale, an isolated `HOME`, and the `env` map from config). Host secrets and the ConAuth user's home directory are not inherited unless you list them. `${VAR}` expansion fails if the variable is missing. ConAuth secret variables are not expanded unless `CONAUTH_ALLOW_SECRET_EXPANSION=true`. Configured MCP commands are part of the trusted computing base.

HTTP upstreams are proxied. URLs must be HTTPS, or HTTP on loopback. The caller's OAuth token is never forwarded. Configure upstream credentials in `headers` if the upstream needs them.

Environment variables are listed in [.env.example](.env.example). Storage defaults to SQLite. Set `CONAUTH_DATABASE_URL` to a PostgreSQL URL to use Postgres (`docker compose --profile postgres up -d`) with the generated `POSTGRES_PASSWORD`.

## Connect Claude

1. Deploy ConAuth on a public HTTPS URL, for example `https://conauth.example.com`.
2. In Claude, open **Customize → Connectors → Add custom connector**.
3. Enter the MCP URL, for example `https://conauth.example.com/mcp/demo`.
4. Choose **OAuth**. Prefer **Claude's OAuth client (CIMD)** or **Automatic registration (DCR)**. Both are supported.
5. If you register your own client, use redirect URI `https://claude.ai/api/mcp/auth_callback`.
6. When the browser opens, enter the ConAuth admin password. If TOTP is enabled, enter the authenticator or recovery code, then approve access.
7. Enable the connector in a conversation and call a tool.

Claude requests `offline_access` when it is listed in authorization server metadata. ConAuth advertises that scope and issues rotating refresh tokens.

## Connect ChatGPT

Custom MCP servers are available on ChatGPT Business, Enterprise, and Edu.

1. Open **Plugins → Add custom MCP server**.
2. Enter a name and the HTTPS MCP URL, for example `https://conauth.example.com/mcp/demo`.
3. Choose **OAuth**. ChatGPT can use CIMD or Dynamic Client Registration.
4. Complete the ConAuth login and consent screen.
5. Scan tools, create the plugin, then `@mention` it in a chat.

ChatGPT requests only `mcp:tools`. It still gets rotating refresh tokens, because it declares the `refresh_token` grant.

## Connect Gemini and Grok

- **Gemini:** gemini.google.com → Settings → Connected Apps → Add a custom app. Enter the MCP URL and complete OAuth. Gemini can register a client automatically when DCR is available.
- **Grok:** [grok.com/connectors](https://grok.com/connectors) → New Connector → Custom. Enter the MCP URL and complete authentication.

The server must be reachable over public HTTPS.

## Security model

- **OAuth 2.1 authorization server** built in. Authorization Code with mandatory PKCE `S256`. Tokens are audience-bound to one `/mcp/{server_id}` Resource Indicator (RFC 8707).
- **Discovery:** RFC 9728 protected resource metadata and RFC 8414 authorization server metadata. Unauthenticated MCP calls return `401` with `WWW-Authenticate: Bearer resource_metadata="..."`. OIDC discovery is not advertised.
- **Client registration:** Dynamic Client Registration (RFC 7591) and Client ID Metadata Documents. DCR is rate-limited, and new registrations replace the oldest unapproved ones. CIMD documents are fetched only for a signed-in admin. Those fetches are HTTPS-only in production, pin the resolved global address, and reject CGNAT and other special-use ranges. CIMD `private_key_jwt` is rejected, unless the document also lists `none`.
- **Refresh tokens** are issued to clients that request `offline_access` or declare the `refresh_token` grant, rotated on use, revoked as a family if a rotated token is reused, and limited to 90 days after the approval. Authorization-code reuse revokes tokens issued for that code.
- **Opaque tokens** are stored as SHA-256 hashes. Access tokens are short-lived. `/revoke` implements RFC 7009 and revokes the refresh family.
- **Consent** is protected by `CONAUTH_ADMIN_PASSWORD`. Optional TOTP can be enrolled in `/admin`; until then login stays password-only. The process will not start with a missing, default, or short password or cookie signing key. Login and TOTP attempts are rate-limited by visitor address, so set `CONAUTH_TRUSTED_PROXIES` to your reverse proxy if it is not on the same host. Changing the password ends every admin session. Cookie POSTs require CSRF tokens. Redirect URIs must be exact matches and must be HTTPS or localhost.
- **Optional static Bearer token** (`CONAUTH_STATIC_TOKEN`) for scripts and tests. Leave it empty. HTTPS deployments refuse it unless break-glass is set, and a configured token must name the MCP servers it can access.
- **Request sizes** are limited: 64 KiB, and 4 MiB on `/mcp`.
- **Shared servers.** All clients of a server id share one upstream process or session. ConAuth keeps their requests and cancellations apart, but anything the MCP server itself remembers is visible to all of them. Declare the server twice under different ids to separate clients.
- **No token passthrough.** ConAuth validates the caller token, then talks to the upstream MCP server with its own process or configured headers.
- **Audit log** records timestamp, client, server, tool, latency, and status. Tool arguments and secrets are not stored.
- **Origin checks** on MCP endpoints reject unexpected browser Origins (DNS rebinding). Requests without an Origin header are allowed so cloud MCP clients can connect.
- Serve ConAuth over HTTPS in production. Put TLS on Caddy or another reverse proxy. Production requires an `https://` public URL. Local HTTP works only with `CONAUTH_NON_PRODUCTION=true`. Do not publish port 8080 without TLS.

## Admin dashboard

The login, consent, and admin pages are available in French and English. They follow the browser language, and a selector on each page changes it.

`/admin` shows:

- Optional TOTP enrollment and status
- Live status of each MCP server and the tools it exposes
- Registered OAuth clients, with one-click revoke
- Clients that still have access, including those that can only refresh it, with one-click revoke
- A button that disconnects every client and every other admin browser
- The audit log of tool calls

## Development

```bash
pip install -e ".[dev]"
ruff check conauth tests
pytest -q
```

CI runs ruff, pytest, and a Docker build.

## Documentation

Longer notes live in [Docs/](Docs/README.md): use cases, architecture, OAuth, the MCP bridge, admin UI, deployment, and current status.

## License

MIT. See [LICENSE](LICENSE).
