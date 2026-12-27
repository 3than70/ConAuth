# Architecture

ConAuth is one FastAPI process. It is both the MCP resource server and the OAuth 2.1 authorization server. There is no external identity provider.

```
AI client
  |  HTTPS, Bearer token
  v
FastAPI app  (conauth/app.py)
  |-- discovery + OAuth     conauth/oauth/routes.py
  |-- admin UI              conauth/web/admin.py
  |-- /mcp/{server_id}      conauth/mcp/routes.py
  |         |
  |         +-- stdio supervisor   conauth/mcp/stdio.py
  |         +-- HTTP proxy         conauth/mcp/http.py
  v
SQLite or PostgreSQL         conauth/db.py
```

## Startup

`conauth.app.create_app()` loads settings from the environment, opens the database, reads `conauth.yaml`, and starts every configured upstream during the FastAPI lifespan. `python -m conauth` runs uvicorn with that factory. Startup fails closed if `CONAUTH_ADMIN_PASSWORD` or `CONAUTH_SECRET_KEY` is missing, default, or too short.

Config lookup order in `conauth/settings.py`:

1. `CONAUTH_CONFIG` if set
2. `./conauth.yaml`
3. `./conauth.example.yaml`

## Request path for a tool call

1. Client `POST /mcp/{server_id}` with `Authorization: Bearer ...`.
2. Origin check. Missing `Origin` is allowed. A present Origin must match the public URL, a built-in AI client origin, or `CONAUTH_ALLOWED_ORIGINS`.
3. Token check. Optional `CONAUTH_STATIC_TOKEN` bound to named servers, otherwise a hashed access token whose resource matches the MCP URL, the public URL, or `{public_url}/mcp`.
4. Session check. `initialize` creates an `Mcp-Session-Id`. Later requests must send that header.
5. `McpManager.forward()` sends the JSON-RPC method to the stdio process or HTTP upstream.
6. `tools/list` and `tools/call` write an audit row: time, client, server, tool, latency, status. Arguments are not stored.

## Storage

`conauth/db.py` uses SQLAlchemy. Default URL is SQLite. A `postgresql://` or `postgres://` URL is rewritten to `postgresql+psycopg://`.

Tables:

- `oauth_clients`
- `authorization_codes`
- `access_tokens`
- `refresh_tokens`
- `mcp_sessions`
- `audit_events`
- `cimd_cache`

Tokens and authorization codes are stored as SHA-256 hashes.

## File map

| Path | Role |
| --- | --- |
| `conauth/app.py` | App factory, `/`, `/health` |
| `conauth/settings.py` | Environment settings and startup secret checks |
| `conauth/config.py` | `conauth.yaml` loader |
| `conauth/ratelimit.py` | Login rate limit, lockout, and CIMD fetch limit |
| `conauth/oauth/` | Authorization server |
| `conauth/mcp/` | Bridge and Streamable HTTP |
| `conauth/web/` | Templates, CSS, admin routes, signed cookie |
| `conauth/demo_mcp.py` | Bundled stdio demo server (`echo`, `add`, `ping`) |
| `scripts/generate-env.sh` | Writes unique admin password and secret key into `.env` |
| `tests/` | Discovery, OAuth, CIMD, stdio, HTTP, admin, security |
| `.github/workflows/ci.yml` | SHA-256 checkout, ruff, pytest, Docker build |
