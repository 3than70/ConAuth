# Status

Main now contains ConAuth v1, `Docs/`, the Critical and High security fixes, the Medium and Low security fixes, the Chrome login CSRF fix, `GROK.md` at the repository root, the Grok commands `.grok/commands/project-goals.md` and `.grok/commands/empirical-research.md`, optional TOTP for admin login, and `Docs/use-cases.md`.  
Optional TOTP pull request: https://github.com/3than70/ConAuth/pull/11  
State: merged  
Merge commit: `5c4159d90d980fd66d9dda61cb3edaaa05bf042f3bc8ead30dd003d777172dd7`

Use-cases documentation pull request: https://github.com/3than70/ConAuth/pull/12  
State: merged  
Merge commit: `a5dda9f1ed7530a28e87d2b516f01e08f8a525d1d93b6654b7be1657c7791efb`

Pages send `Referrer-Policy: no-referrer`, so a Chrome form POST sends `Origin: null` and no Referer. Cookie-authenticated POSTs accept that opaque Origin when the CSRF token matches. A foreign Origin is still rejected.

Previous merged Grok agent files pull request: https://github.com/3than70/ConAuth/pull/9  
Merge commit: `8d2b60ddb09dd60d6ca2f266f0c5c101acf830c6f97a7b26a5557590513a4ebd`

Previous merged Chrome login CSRF pull request: https://github.com/Than70/ConAuth/pull/7  
Merge commit: `c4649c2b2b1349152e776235b12f17bd35717b65d88a0772903ce768799698e3`

Previous merged security pull request: https://github.com/Than70/ConAuth/pull/5  
Merge commit: `ae1f0dc92f19a0930736000d8addeab20656757a567cb1e22473ce19bb09e348`

## What was built

ConAuth v1 is a FastAPI app that:

- Loads upstream MCP servers from `conauth.yaml`
- Supervises stdio processes and proxies HTTP MCP servers
- Exposes each server at `/mcp/{server_id}` over Streamable HTTP
- Reopens the session of an HTTP MCP server that restarted, and keeps its status up to date
- Runs a built-in OAuth 2.1 authorization server with PKCE, DCR, CIMD, refresh rotation, and audience checks
- Serves login, consent, and an `/admin` dashboard
- Optional TOTP after the admin password, enrolled in `/admin`
- Pages in French and English, following the browser language, with a selector on each page
- Ships Docker Compose, a Caddy example, pytest, ruff, and GitHub Actions

The bundled demo server is `conauth.demo_mcp` with tools `echo`, `add`, and `ping`.

The Critical and High fixes on main:

- Startup refuses a missing, published-default, or short `CONAUTH_ADMIN_PASSWORD` (at least 12 characters) or `CONAUTH_SECRET_KEY` (at least 32 characters). `.env.example` leaves those fields empty. `scripts/generate-env.sh` writes unique values. Compose requires both variables.
- CIMD fetches resolve DNS, reject non-global addresses including CGNAT `100.64.0.0/10`, pin the connection with TLS hostname verification, re-check the peer, stream-cap the body at 64 KiB, require JSON, ignore environment proxies, and rate-limit fetches. `CONAUTH_CIMD_ALLOW_HTTP` and `CONAUTH_CIMD_ALLOW_PRIVATE` apply only when `CONAUTH_NON_PRODUCTION=true` and the public URL is HTTP.
- `POST /login` is rate-limited by IP, with progressive delay and lockout, and slowed down globally. Password compare hashes both sides so length is not leaked.
- `CONAUTH_STATIC_TOKEN` is unset by default. HTTPS public URLs refuse it unless `CONAUTH_STATIC_TOKEN_BREAK_GLASS=true`. When set, `CONAUTH_STATIC_TOKEN_SERVERS` must name allowed MCP servers. Use is audited as `static_token`. The token value is not logged.
- stdio children get a reduced environment, an isolated `HOME`/`TMPDIR`/working directory, best-effort Linux landlock, and a privilege drop to `conauth-mcp` or `nobody` when the parent is root. Configured MCP commands remain part of the trusted computing base.

The Medium and Low fixes on main:

- Cookie-authenticated POSTs require a CSRF token. A present Origin or Referer must match `CONAUTH_PUBLIC_URL`. Login, consent, and admin send `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- Login `next` accepts only `/admin` or a local `/authorize?...` path. After login from authorize, the browser returns to that authorize URL.
- DCR is rate-limited, and a new registration replaces the oldest unapproved one. Consent marks clients unverified and shows the full redirect host. Redirect URIs with userinfo, backslashes, or non-canonical forms are rejected. Stored grant types are enforced at `/token`.
- `resource` is required and must be one `/mcp/{server_id}`. The public URL and `/mcp` are no longer token wildcards.
- Authorization-code reuse revokes tokens issued for that code. Code consume and refresh rotation are atomic. PKCE challenge format is checked at authorize. Revoking an access token also revokes its refresh family.
- MCP sessions are bound to the creating client id and token hash. Idle sessions expire.
- HTTP upstreams must be HTTPS, or HTTP on loopback. Only needed MCP methods are forwarded. Clients get generic upstream errors. Redirects are not followed.
- CIMD `private_key_jwt` is rejected, unless the document also lists `none`.
- Production requires an `https://` public URL and Secure cookies. Local HTTP stays available when `CONAUTH_NON_PRODUCTION=true`. Docs say port 8080 must not be published without TLS.
- Compose PostgreSQL requires a generated `POSTGRES_PASSWORD`. The published `conauth` database password is gone.
- Responses set CSP, `Referrer-Policy: no-referrer`, and the Caddy example sets HSTS.
- Audit fields are unchanged. Tool names are capped. Upstream bodies and stdio stderr are redacted in client errors and logs.
- Authorization codes default to 60 seconds.
- Admin sessions are stored server-side, rotated on login, and revoked on logout.
- `/.well-known/openid-configuration` returns 404. RFC 8414 metadata remains.
- Unused clients expire, CIMD cache rows are evicted, and DCR has a client quota.
- Missing `${VAR}` expansions fail config load. ConAuth secret variables are not expanded into MCP env or headers unless explicitly allowed.
- The landing page hides MCP server URLs from anonymous users.

The Chrome login CSRF fix on main:

- `origin_matches_public_url` treats `Origin: null` as opaque. Chrome sends that value on form POST when `Referrer-Policy` is `no-referrer`.
- A missing Origin and Referer is accepted only with a valid CSRF token. `Sec-Fetch-Site: cross-site` or `same-site` is rejected.
- A foreign Origin such as `https://evil.example` is still rejected.
- Consent CSP `form-action` includes the validated redirect origin, so Chrome can follow the OAuth callback after Approve or Deny.

Optional TOTP on main:

- TOTP stays off until an admin enrolls, so the local quickstart still signs in with the password only.
- After a correct password, enabled TOTP requires `/login/totp` before the admin session is created. The same step applies to OAuth consent login.
- Enrollment in `/admin` shows a QR code of the `otpauth` URI, plus the secret and URI for manual entry, confirms with a 6-digit code, then shows one-time recovery codes. Recovery codes are stored as hashes. The TOTP secret is stored encrypted.
- TOTP attempts are rate-limited. CSRF, Origin, and session rules still apply.

The Grok agent files on main:

- `GROK.md` is tracked at the repository root. It covers ConAuth, architecture, run/test/lint, security invariants, and agent rules. It contains no secrets, private hostnames, personal data, or local-only paths.
- `.grok/commands/project-goals.md` measures ConAuth against documented success criteria.
- `.grok/commands/empirical-research.md` evaluates a proposed change against project principles with a cheap empirical check.
- `.gitignore` no longer ignores `GROK.md`.

Documentation on main:

- `Docs/use-cases.md` describes practical cases where ConAuth helps. ConAuth does not provide the MCP server. It exposes and protects an MCP server the operator already runs. The page covers a local project-files MCP used from Claude, a small team notes server, and trying an MCP tool from ChatGPT without an external identity provider. A built-in MCP server is noted as a later idea, separate from the bridge.

Hardening before a public deployment:

- Request bodies and registrations are limited in size.
- Anonymous requests cannot trigger a CIMD fetch, store a CIMD client, or lock the admin out.
- DNS lookups do not block other requests.
- A large message from a stdio server fails one call, not the server.
- Cancellations are scoped to the client that sent the request.
- MCP processes cannot read ConAuth's working directory when landlock is available.
- Revoking a CIMD client voids its unused codes and requires a new approval.
- Access ends 90 days after an approval, is listed in `/admin` until then, and can be ended for every client at once.

## Verification

Local, on this TOTP change:

- `ruff check conauth tests` passed
- `pytest -q` reported 75 passed

CI on the merged Grok agent files, merge commit `8d2b60d`:

- ruff passed
- pytest 62 passed
- Docker image `conauth:ci` built

CI on the merged Chrome login CSRF fix, merge commit `c4649c2`:

- ruff passed
- pytest 62 passed
- Docker image `conauth:ci` built

Chrome verification recorded with the merged fix:

- Chrome form login: wrong password showed `Invalid password`; the correct password opened `/admin`
- Chrome consent Approve redirected to the client callback with `code=`
- Chrome client revoke, session revoke, and Sign out succeeded
- Those Chrome POSTs sent `Origin: null` and no Referer

## Known limits

- CIMD clients are treated as public clients. A document that offers only `private_key_jwt` is rejected until verification exists.
- GET SSE is a keepalive stream, not resumable.
- Legacy HTTP+SSE transport is not implemented.
- One stdio process, or one HTTP session, is shared by every client of that server id. State kept by the MCP server is visible to all of them.
- The process refuses to start unless `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` are unique and long enough.
- `CONAUTH_STATIC_TOKEN` is unset by default. When set it must name allowed servers, and HTTPS public URLs refuse it unless break-glass is enabled.
- stdio children get an isolated HOME and working directory. The default Docker image runs ConAuth as non-root `conauth`, so those children still share that uid. Landlock is best-effort and is skipped when the kernel does not support it. Full OS-user isolation needs a runtime that can drop privileges.
- Local HTTP, including the Docker quickstart on port 8080, requires `CONAUTH_NON_PRODUCTION=true`. Production must use HTTPS and leave that flag false.
- Docker Compose PostgreSQL is behind the `postgres` profile and is unused until `CONAUTH_DATABASE_URL` points at it with the generated `POSTGRES_PASSWORD`.

## Next steps

- Put ConAuth behind HTTPS before connecting Claude, ChatGPT, Gemini, or Grok
- Replace the demo server in `conauth.yaml` with the real stdio or HTTP MCP servers
- Keep this folder aligned with the code whenever behavior changes
