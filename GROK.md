# GROK.md

Instructions for coding agents working on ConAuth. Read this file, `README.md`, and `Docs/` before changing code.

The public repository is https://github.com/3than70/ConAuth (formerly Than70/ConAuth). This file is tracked at the repository root.

## Language

Answer in French or English, matching the language of the request. If the request language is unclear, answer in French.

## What ConAuth is

ConAuth is a lightweight, MIT-licensed, self-hostable bridge. It turns a local MCP server (stdio or HTTP) into a remote MCP endpoint (Streamable HTTP) protected by OAuth 2.1. Claude, ChatGPT, Gemini, and Grok can connect to it directly.

There is no external identity provider: no Keycloak, Authentik, or Auth0. ConAuth is both the MCP resource server and the OAuth 2.1 authorization server.

Each configured server is exposed at `POST /mcp/{server_id}`. Unauthenticated MCP calls return `401` with `WWW-Authenticate` and RFC 9728 resource metadata.

## Architecture

One FastAPI process. Startup loads environment settings, opens the database, reads `conauth.yaml`, and starts every configured upstream.

```
AI client
  |  HTTPS, Bearer token
  v
FastAPI app  (conauth/app.py)
  |-- discovery + OAuth     conauth/oauth/
  |-- admin UI              conauth/web/
  |-- /mcp/{server_id}      conauth/mcp/
  |         |
  |         +-- stdio supervisor
  |         +-- HTTP proxy
  v
SQLite or PostgreSQL         conauth/db.py
```

### `conauth/` package

| Path | Role |
| --- | --- |
| `conauth/app.py` | App factory, `/`, `/health`, security headers |
| `conauth/__main__.py` | `python -m conauth` entry point |
| `conauth/settings.py` | Environment settings and startup secret checks |
| `conauth/config.py` | `conauth.yaml` loader and `${VAR}` expansion |
| `conauth/db.py` | SQLAlchemy models; tokens stored as SHA-256 hashes |
| `conauth/crypto.py` | Token generation and constant-time compares |
| `conauth/totp.py` | Optional TOTP enrollment, QR code, verification, and recovery codes |
| `conauth/ratelimit.py` | In-process login, TOTP, DCR, and CIMD fetch limits |
| `conauth/redact.py` | Redaction of upstream bodies and stdio stderr |
| `conauth/oauth/` | Authorization server, PKCE, DCR, CIMD |
| `conauth/mcp/` | Streamable HTTP bridge, stdio supervisor, HTTP proxy |
| `conauth/web/` | Server-rendered login, consent, admin, CSRF, sessions, French and English text (`i18n.py`) |
| `conauth/demo_mcp.py` | Bundled stdio demo (`echo`, `add`, `ping`) |

Config lookup order: `CONAUTH_CONFIG` if set, then `./conauth.yaml`, then `./conauth.example.yaml`.

### `Docs/`

`Docs/` describes how the implementation behaves. Start at `Docs/README.md`.

| Document | What it covers |
| --- | --- |
| `Docs/use-cases.md` | Practical cases where ConAuth exposes and protects an existing MCP server |
| `Docs/architecture.md` | Process layout, request path, storage, file map |
| `Docs/oauth.md` | OAuth 2.1, discovery, DCR, CIMD, tokens |
| `Docs/mcp-bridge.md` | stdio and HTTP upstreams, Streamable HTTP, sessions |
| `Docs/admin.md` | Login, consent, `/admin`, audit log |
| `Docs/deployment.md` | Local run, Docker Compose, Caddy, environment variables |
| `Docs/status.md` | What is on `main`, CI, known limits, next steps |

`README.md` is the install and client-connection guide.

When behavior changes, update the matching `Docs/` page and `Docs/status.md` in the same change. Keep `Docs/status.md` and `Docs/architecture.md` aligned with `main`.

## Run, test, and lint

Python 3.12 or newer.

Local Python:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
cp conauth.example.yaml conauth.yaml
export $(grep -v '^#' .env | xargs)
python -m conauth
```

Generate unique secrets before starting. `.env.example` leaves `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` empty. `scripts/generate-env.sh` writes unique values. The process refuses to start without them.

Lint and tests:

```bash
ruff check conauth tests
pytest -q
```

Docker Compose (local HTTP quickstart):

```bash
cp .env.example .env
cp conauth.example.yaml conauth.yaml
./scripts/generate-env.sh
docker compose up -d
```

The documented local quickstart sets `CONAUTH_NON_PRODUCTION=true` and serves HTTP on localhost. Optional PostgreSQL: `docker compose --profile postgres up -d`, then point `CONAUTH_DATABASE_URL` at it with the generated `POSTGRES_PASSWORD`.

CI (`.github/workflows/ci.yml`) runs `ruff check conauth tests`, `pytest -q`, and `docker build -t conauth:ci .`. Keep those jobs green.

Production requires an `https://` public URL and a TLS reverse proxy. Do not publish port 8080 without TLS. See `Caddyfile.example` and `Docs/deployment.md`.

## Security invariants

Do not reopen findings closed by the merged security pull requests. Details live in `Docs/status.md`.

### C1 — startup secrets

Startup refuses a missing, published-default, or short `CONAUTH_ADMIN_PASSWORD` (at least 12 characters) or `CONAUTH_SECRET_KEY` (at least 32 characters). Compose requires both variables.

### H1 — CIMD fetch

CIMD documents are fetched only for a signed-in admin. Fetches resolve DNS, reject non-global addresses including CGNAT `100.64.0.0/10`, pin the connection with TLS hostname verification, re-check the peer, stream-cap the body at 64 KiB, require JSON, ignore environment proxies, and rate-limit fetches. `CONAUTH_CIMD_ALLOW_HTTP` and `CONAUTH_CIMD_ALLOW_PRIVATE` apply only when `CONAUTH_NON_PRODUCTION=true` and the public URL is HTTP.

### H2 — login rate limit

`POST /login` is rate-limited by IP, with progressive delay and lockout. The global limit slows password attempts down and must not refuse them, or anyone could lock the admin out. Password compare hashes both sides so length is not leaked.

### Optional TOTP

TOTP stays off until an admin enrolls in `/admin`. After a correct password, enabled TOTP requires `POST /login/totp` before the admin session is created. The same step applies to OAuth consent login. Enrollment shows a QR code of the `otpauth` URI, plus the secret and URI for manual entry, then confirms with a 6-digit code. Recovery codes are stored only as hashes. The TOTP secret is stored encrypted and must not appear in Docs, `GROK.md`, logs, or commits. TOTP attempts are rate-limited.

### H3 — static token

`CONAUTH_STATIC_TOKEN` is unset by default. HTTPS public URLs refuse it unless `CONAUTH_STATIC_TOKEN_BREAK_GLASS=true`. When set, `CONAUTH_STATIC_TOKEN_SERVERS` must name allowed MCP servers. Use is audited as `static_token`. The token value is not logged.

### H4 — stdio isolation

stdio children get a reduced environment, an isolated `HOME`/`TMPDIR`/working directory, best-effort Linux landlock, and a privilege drop to `conauth-mcp` or `nobody` when the parent is root. Configured MCP commands remain part of the trusted computing base. In the default Docker image, children still share the `conauth` uid.

### Medium and Low

- Cookie-authenticated POSTs require a CSRF token. A present Origin or Referer must match `CONAUTH_PUBLIC_URL`. Login, consent, and admin send `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- Login `next` accepts only `/admin` or a local `/authorize?...` path.
- DCR is rate-limited and capped. Consent marks clients unverified and shows the redirect registrable domain. Redirect URIs with userinfo, backslashes, or non-canonical forms are rejected. Stored grant types are enforced at `/token`.
- `resource` is required and must be one `/mcp/{server_id}`. The public URL and `/mcp` are not token wildcards.
- Authorization-code reuse revokes tokens issued for that code. Code consume and refresh rotation are atomic. PKCE challenge format is checked at authorize. Revoking an access token also revokes its refresh family.
- MCP sessions are bound to the creating client id and token hash. Idle sessions expire.
- HTTP upstreams must be HTTPS, or HTTP on loopback. Only needed MCP methods are forwarded. Clients get generic upstream errors. Redirects are not followed. Caller OAuth tokens are never forwarded.
- CIMD `private_key_jwt` is rejected, unless the document also lists `none`.
- Production requires an `https://` public URL and Secure cookies. Local HTTP stays available when `CONAUTH_NON_PRODUCTION=true`.
- Compose PostgreSQL requires a generated `POSTGRES_PASSWORD`.
- Responses set CSP, `Referrer-Policy: no-referrer`, and the Caddy example sets HSTS.
- Audit fields stay timestamp, client, server, tool, latency, and status. Tool arguments and secrets are not stored. Tool names are capped. Upstream bodies and stdio stderr are redacted in client errors and logs.
- Authorization codes default to 60 seconds.
- Admin sessions are stored server-side, rotated on login, and revoked on logout.
- `/.well-known/openid-configuration` returns 404. RFC 8414 metadata remains.
- Unused clients expire, CIMD cache rows are evicted, and DCR has a client quota.
- Missing `${VAR}` expansions fail config load. ConAuth secret variables are not expanded into MCP env or headers unless `CONAUTH_ALLOW_SECRET_EXPANSION=true`.
- The landing page hides MCP server URLs from anonymous users.

### Chrome login CSRF

Pages send `Referrer-Policy: no-referrer`, so a Chrome form POST sends `Origin: null` and no Referer. Cookie-authenticated POSTs accept that opaque Origin when the CSRF token matches. A missing Origin and Referer is accepted only with a valid CSRF token. `Sec-Fetch-Site: cross-site` or `same-site` is rejected. A foreign Origin is still rejected. Consent CSP `form-action` includes the validated redirect origin so Chrome can follow the OAuth callback.

### Default rate limits

Counters are in process memory (`conauth/ratelimit.py`, `conauth/settings.py`):

| Limit | Default |
| --- | --- |
| Login per IP | 10 per 900 seconds |
| Login global | 50 per 900 seconds |
| Login lockout | 5 failures, 900 seconds |
| Login delay base | 0.25 seconds |
| TOTP attempts | Same numeric limits as login, separate counter |
| DCR per IP | 10 per 3600 seconds |
| DCR global | 30 per 3600 seconds |
| DCR max clients | 50 |
| CIMD fetches | 30 per 60 seconds |

## Commands

Slash commands live in `.grok/commands/`:

- `/project-goals` measures ConAuth against documented success criteria. It reports; it does not change code.
- `/empirical-research` evaluates a proposed change against project principles with a cheap empirical check, then a verdict.

Read those files when a request names either command.

## Agent rules

- Do not commit `.env`, `conauth.yaml`, database files, or generated secrets.
- Do not put secrets, private hostnames, personal data, or machine-local paths in committed files.
- Do not weaken OAuth, CSRF, origin checks, rate limits, secret checks, or stdio isolation without an explicit request.
- Prefer the existing tests in `tests/` when changing security behavior. Add a regression test for a security fix.
- Page text is bilingual. When adding or changing visible text, wrap it in `t()` and add the French entry in `conauth/web/i18n.py`.
- Keep CI green: ruff, pytest, and the Docker build.
