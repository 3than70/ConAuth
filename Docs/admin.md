# Admin and consent UI

The UI is server-rendered HTML in `conauth/web/templates/` with CSS in `conauth/web/static/style.css`. There is no frontend framework.

## Pages

| Route | Purpose |
| --- | --- |
| `GET /` | Discovery links. MCP endpoint URLs are shown only to a signed-in admin |
| `GET /admin` | Dashboard, or the login form if the session is missing |
| `POST /login` | Checks `CONAUTH_ADMIN_PASSWORD`. Rate-limited by IP, with lockout, and slowed down when many addresses try at once. CSRF required. A foreign Origin is rejected. Chrome `Origin: null` from `Referrer-Policy: no-referrer` is accepted with a valid CSRF token. If TOTP is enabled, a correct password starts a short-lived pending login and redirects to `/login/totp` without creating the admin session |
| `GET /login/totp` | Second login step when TOTP is enabled. Requires the pending-login cookie from a successful password check |
| `POST /login/totp` | Accepts a 6-digit TOTP code or a one-time recovery code, then creates the admin session. Rate-limited. CSRF and Origin rules match login |
| `POST /language` | Stores the page language, `fr` or `en`, and returns to the current page. CSRF and Origin rules match login |
| `POST /logout` | Revokes the server-side admin session and clears the cookie |
| `GET /authorize` | Login, then consent. When TOTP is enabled, consent waits until the TOTP step succeeds |
| `POST /authorize` | Approve or deny. CSRF required. Same Origin rules as login |
| `POST /admin/totp/start` | Starts TOTP enrollment for a signed-in admin |
| `GET /admin/totp` | Shows the pending enrollment QR code, secret, and `otpauth` URI |
| `POST /admin/totp/confirm` | Confirms enrollment with a 6-digit code, enables TOTP, and shows recovery codes once |
| `POST /admin/totp/cancel` | Drops an unfinished enrollment |
| `POST /admin/totp/disable` | Turns TOTP off after the admin password and a current TOTP or recovery code |

The admin cookie is `conauth_admin`, HttpOnly, SameSite=Lax, 12 hours. It is marked Secure when `CONAUTH_PUBLIC_URL` starts with `https://` or `CONAUTH_NON_PRODUCTION` is false. The cookie holds a signed session id; the session row lives in `admin_sessions` and is rotated on login. The signing key also depends on the admin password, so changing the password ends every admin session. It does not disconnect clients: use **Disconnect everything** for that.

Login, consent, and admin responses set `Content-Security-Policy` with `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Consent also adds the validated redirect URI origin to `form-action`, because Chrome applies that directive to the OAuth callback redirect after Approve or Deny. HTML and OAuth redirects send `Referrer-Policy: no-referrer`.

The process refuses to start unless `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` are set to unique values that meet the length checks in [deployment.md](deployment.md). Failed logins add a progressive delay. After repeated failures from one IP, that IP is locked out and later attempts return `429`. The global limit only slows password attempts down, because refusing them would let anyone keep the admin out. An IPv6 `/64` counts as one address. Behind a reverse proxy, the address comes from `X-Forwarded-For` when the proxy is listed in `CONAUTH_TRUSTED_PROXIES`.

Login `next` must be a relative path that starts with a single `/` and does not start with `//` or `/\`. Only `/admin` and `/authorize?...` are accepted. After login from authorize, the browser returns to that local authorize URL.

## Language

Every page is available in French and English. The first visit follows the browser's `Accept-Language` header, and English is used when neither language is listed. The selector at the top of each page stores the choice for one year in the `conauth_lang` cookie (HttpOnly, SameSite=Lax, Secure under the same rule as the admin cookie).

After a change, the browser returns to the same step. A pending OAuth request is kept. Only known local pages are accepted as the return target. The recovery-codes page has no selector, because reloading it would lose the codes.

Text lives in `conauth/web/i18n.py`, keyed by the English sentence. `tests/test_i18n.py` fails when a page or an error message has no French entry. OAuth JSON errors, logs, and stored audit values stay in English.

## Optional TOTP

TOTP stays off until an admin enrolls in `/admin`. The local quickstart therefore still signs in with the admin password only.

Enrollment, while signed in:

1. `POST /admin/totp/start` generates a secret, stores it encrypted with a key derived from `CONAUTH_SECRET_KEY`, and shows a QR code of the `otpauth://totp/ConAuth:admin` URI plus the secret and URI for manual entry.
2. The admin scans the QR code or enters the secret in an authenticator app and submits a 6-digit code to `POST /admin/totp/confirm`.
3. On success ConAuth enables TOTP, stores only SHA-256 hashes of eight one-time recovery codes, and shows those codes once.

The TOTP secret is never stored in plaintext and is not written to Docs, `GROK.md`, the audit log, or process logs. After TOTP is enabled, a correct password sets a five-minute HttpOnly pending-login cookie. The admin session is created only after `POST /login/totp` accepts a current code or an unused recovery code. A used TOTP time-step is rejected if it is replayed. TOTP attempts use the same numeric rate limits, delay, and lockout as password login, on a separate counter. Here the global limit refuses attempts: this step is reached only with the password, and a 6-digit code needs a hard limit.

`POST /admin/totp/disable` requires the admin password and a current TOTP or recovery code.

## Dashboard contents

`GET /admin` refreshes `tools/list` for each upstream, then shows:

- Optional TOTP enrollment, status, and disable
- MCP servers: id, transport, status, last error, public endpoint, tool names
- OAuth clients: name, client id, registration type, redirect URIs, revoke
- Active sessions: one row per approval that still gives access, including clients whose access token expired but that can refresh it
- Audit log: last 100 events with time, client, server, tool or method, latency, status

Revoke actions require CSRF and the same Origin rules as login:

- `POST /admin/clients/revoke` with `client_id` revokes the client and its tokens
- `POST /admin/sessions/{token_hash}/revoke` revokes that access or refresh token and its refresh family
- `POST /admin/disconnect-all` revokes every client's tokens and unused authorization codes, and every other admin session

A revoked CIMD client can ask again, and needs a new approval. Codes issued before the revocation stay unusable.

Admin `last_error` values are generic. Upstream bodies and stdio stderr are not copied into the dashboard.

## Audit log

`conauth/mcp/routes.py` records `tools/list` and `tools/call`. Successful static-token authentication is also recorded as method `static_token` with client id `static-token`. Stored fields are timestamp, client id, server id, method, tool name, latency, and status. Tool names are capped at 128 characters. Tool arguments, results, passwords, and tokens are not stored. The static token value is never written to the audit log or process logs.

## Consent details

The consent page shows client name, client id, registration type, redirect URI, full redirect host, resource, and scopes. Every dynamically registered or CIMD client is labeled unverified, with a reminder that it chose its own name. If the redirect URI is localhost, it warns that the user should approve only a login they started.
