# Status

Main now contains ConAuth v1, `Docs/`, and the Critical and High security fixes.  
Pull request: https://github.com/Than70/Conauth/pull/3  
State: merged  
Merge commit: `253235bfd1c426164202da1d3323a2c571c2b85953e205e3819676fb5292db9b`

## What was built

ConAuth v1 is a FastAPI app that:

- Loads upstream MCP servers from `conauth.yaml`
- Supervises stdio processes and proxies HTTP MCP servers
- Exposes each server at `/mcp/{server_id}` over Streamable HTTP
- Runs a built-in OAuth 2.1 authorization server with PKCE, DCR, CIMD, refresh rotation, and audience checks
- Serves login, consent, and an `/admin` dashboard
- Ships Docker Compose, a Caddy example, pytest, ruff, and GitHub Actions

The bundled demo server is `conauth.demo_mcp` with tools `echo`, `add`, and `ping`.

The Critical and High fixes on main:

- Startup refuses a missing, published-default, or short `CONAUTH_ADMIN_PASSWORD` (at least 12 characters) or `CONAUTH_SECRET_KEY` (at least 32 characters). `.env.example` leaves those fields empty. `scripts/generate-env.sh` writes unique values. Compose requires both variables.
- CIMD fetches resolve DNS, reject non-global addresses including CGNAT `100.64.0.0/10`, pin the connection with TLS hostname verification, re-check the peer, stream-cap the body at 64 KiB, require JSON, ignore environment proxies, and rate-limit fetches. `CONAUTH_CIMD_ALLOW_HTTP` and `CONAUTH_CIMD_ALLOW_PRIVATE` apply only when `CONAUTH_NON_PRODUCTION=true` and the public URL is HTTP.
- `POST /login` is rate-limited by IP and globally, with progressive delay and lockout. Password compare hashes both sides so length is not leaked.
- `CONAUTH_STATIC_TOKEN` is unset by default. HTTPS public URLs refuse it unless `CONAUTH_STATIC_TOKEN_BREAK_GLASS=true`. When set, `CONAUTH_STATIC_TOKEN_SERVERS` must name allowed MCP servers. Use is audited as `static_token`. The token value is not logged.
- stdio children get a reduced environment, an isolated `HOME`/`TMPDIR`/working directory, best-effort Linux landlock, and a privilege drop to `conauth-mcp` or `nobody` when the parent is root. Configured MCP commands remain part of the trusted computing base.

## Verification

Local, on this documentation change against current main:

- `ruff check conauth tests` passed
- `pytest -q` reported 39 passed

CI on the merged security branch, merge commit `253235b`:

- ruff passed
- pytest 39 passed
- Docker image `conauth:ci` built

## Known limits

- CIMD clients are treated as public clients. `private_key_jwt` is not implemented.
- GET SSE is a keepalive stream, not resumable.
- Legacy HTTP+SSE transport is not implemented.
- One stdio process is shared by every client of that server id.
- The process refuses to start unless `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` are unique and long enough.
- `CONAUTH_STATIC_TOKEN` is unset by default. When set it must name allowed servers, and HTTPS public URLs refuse it unless break-glass is enabled.
- stdio children get an isolated HOME and working directory. The default Docker image runs ConAuth as non-root `conauth`, so those children still share that uid. Landlock is best-effort and is skipped when the kernel does not support it. Full OS-user isolation needs a runtime that can drop privileges.
- Medium and low findings from the security review are still open, including CSRF tokens, login `next` handling, open DCR, default token audience, authorization-code reuse, MCP session binding, HTTP upstream relay, CIMD `private_key_jwt`, HTTPS enforcement, Compose PostgreSQL credentials, and security headers.
- Docker Compose PostgreSQL is behind the `postgres` profile and is unused until `CONAUTH_DATABASE_URL` points at it.

## Next steps

- Put ConAuth behind HTTPS before connecting Claude, ChatGPT, Gemini, or Grok
- Replace the demo server in `conauth.yaml` with the real stdio or HTTP MCP servers
- Address the remaining medium and low security findings before a public HTTPS launch
- Keep this folder aligned with the code whenever behavior changes
