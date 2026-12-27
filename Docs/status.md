# Status

Branch: `cursor/conauth-v1-70b3`  
Pull request: https://github.com/Than70/Conauth/pull/1  
State: open, not merged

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
- `pytest -q` reported 18 passed
- Live smoke covered discovery, 401 `WWW-Authenticate`, OAuth login/consent, stdio `tools/call`, and refresh
- Browser checks covered landing, login, admin, discovery JSON, and mobile layout

CI on commit `688b8e7` (Docs/ and `.gitignore`):

- ruff passed
- pytest 18 passed
- Docker image `conauth:ci` built

The previous green run was `8fc3010`, before the documentation commit.

## Known limits

- CIMD clients are treated as public clients. `private_key_jwt` is not implemented.
- GET SSE is a keepalive stream, not resumable.
- Legacy HTTP+SSE transport is not implemented.
- One stdio process is shared by every client of that server id.
- Default secrets in settings are development placeholders. Production must set `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY`.
- `CONAUTH_STATIC_TOKEN` bypasses OAuth when set. Leave it empty in production unless a script needs it.
- Docker Compose PostgreSQL is behind the `postgres` profile and is unused until `CONAUTH_DATABASE_URL` points at it.

## Next steps

- Review and merge only after a human decides to land PR #1
- Put ConAuth behind HTTPS before connecting Claude, ChatGPT, Gemini, or Grok
- Replace the demo server in `conauth.yaml` with the real stdio or HTTP MCP servers
- Keep this folder aligned with the code whenever behavior changes
