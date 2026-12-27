# Admin and consent UI

The UI is server-rendered HTML in `conauth/web/templates/` with CSS in `conauth/web/static/style.css`. There is no frontend framework.

## Pages

| Route | Purpose |
| --- | --- |
| `GET /` | Discovery links. MCP endpoint URLs are shown only to a signed-in admin |
| `GET /admin` | Dashboard, or the login form if the session is missing |
| `POST /login` | Checks `CONAUTH_ADMIN_PASSWORD`. Rate-limited by IP and globally, with lockout. CSRF required. A foreign Origin is rejected. Chrome `Origin: null` from `Referrer-Policy: no-referrer` is accepted with a valid CSRF token |
| `POST /logout` | Revokes the server-side admin session and clears the cookie |
| `GET /authorize` | Login, then consent |
| `POST /authorize` | Approve or deny. CSRF required. Same Origin rules as login |

The admin cookie is `conauth_admin`, HttpOnly, SameSite=Lax, 12 hours. It is marked Secure when `CONAUTH_PUBLIC_URL` starts with `https://` or `CONAUTH_NON_PRODUCTION` is false. The cookie holds a signed session id; the session row lives in `admin_sessions` and is rotated on login.

Login, consent, and admin responses set `Content-Security-Policy` with `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Consent also adds the validated redirect URI origin to `form-action`, because Chrome applies that directive to the OAuth callback redirect after Approve or Deny. HTML and OAuth redirects send `Referrer-Policy: no-referrer`.

The process refuses to start unless `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` are set to unique values that meet the length checks in [deployment.md](deployment.md). Failed logins add a progressive delay. After repeated failures from one IP, that IP is locked out and later attempts return `429`.

Login `next` must be a relative path that starts with a single `/` and does not start with `//` or `/\`. Only `/admin` and `/authorize?...` are accepted. After login from authorize, the browser returns to that local authorize URL.

## Dashboard contents

`GET /admin` refreshes `tools/list` for each upstream, then shows:

- MCP servers: id, transport, status, last error, public endpoint, tool names
- OAuth clients: name, client id, registration type, redirect URIs, revoke
- Active sessions: unexpired, unrevoked access tokens
- Audit log: last 100 events with time, client, server, tool or method, latency, status

Revoke actions require CSRF and the same Origin rules as login:

- `POST /admin/clients/revoke` with `client_id` revokes the client and its tokens
- `POST /admin/sessions/{token_hash}/revoke` revokes that access token and its refresh family

Admin `last_error` values are generic. Upstream bodies and stdio stderr are not copied into the dashboard.

## Audit log

`conauth/mcp/routes.py` records `tools/list` and `tools/call`. Successful static-token authentication is also recorded as method `static_token` with client id `static-token`. Stored fields are timestamp, client id, server id, method, tool name, latency, and status. Tool names are capped at 128 characters. Tool arguments, results, passwords, and tokens are not stored. The static token value is never written to the audit log or process logs.

## Consent details

The consent page shows client name, client id, registration type, redirect URI, registrable domain of the redirect host, resource, and scopes. Every dynamically registered or CIMD client is labeled unverified. If the redirect URI is localhost, it warns that the user should approve only a login they started.
