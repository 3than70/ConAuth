# Status

Main now contains ConAuth v1 and `Docs/`.  
Pull request: https://github.com/Than70/Conauth/pull/1  
State: merged  
Merge commit: `4237c6463309135f71563d1f5161c2599d1f7d62c4ae44e35a05e09b2e0ac69d`

## What was built

ConAuth v1 is a FastAPI app that:

- Loads upstream MCP servers from `conauth.yaml`
- Supervises stdio processes and proxies HTTP MCP servers
- Exposes each server at `/mcp/{server_id}` over Streamable HTTP
- Runs a built-in OAuth 2.1 authorization server with PKCE, DCR, CIMD, refresh rotation, and audience checks
- Serves login, consent, and an `/admin` dashboard
- Ships Docker Compose, a Caddy example, pytest, ruff, and GitHub Actions

The bundled demo server is `conauth.demo_mcp` with tools `echo`, `add`, and `ping`.

## Verification

Local:

- `ruff check conauth tests` passed
- `pytest -q` reported 38 passed
- Live smoke covered discovery, 401 `WWW-Authenticate`, OAuth login/consent, stdio `tools/call`, and refresh
- Browser checks covered landing, login, admin, discovery JSON, and mobile layout

CI on the merged branch, including commit `688b8e7`:

- ruff passed
- pytest 18 passed
- Docker image `conauth:ci` built

## Known limits

- CIMD clients are treated as public clients. `private_key_jwt` is not implemented.
- GET SSE is a keepalive stream, not resumable.
- Legacy HTTP+SSE transport is not implemented.
- One stdio process is shared by every client of that server id.
- The process refuses to start unless `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` are unique and long enough.
- `CONAUTH_STATIC_TOKEN` is unset by default. When set it must name allowed servers, and HTTPS public URLs refuse it unless break-glass is enabled.
- stdio children get an isolated HOME and working directory. The default Docker image still runs those children as the same non-root uid as ConAuth.
- Docker Compose PostgreSQL is behind the `postgres` profile and is unused until `CONAUTH_DATABASE_URL` points at it.

## Next steps

- Put ConAuth behind HTTPS before connecting Claude, ChatGPT, Gemini, or Grok
- Replace the demo server in `conauth.yaml` with the real stdio or HTTP MCP servers
- Keep this folder aligned with the code whenever behavior changes
