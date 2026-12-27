# Admin and consent UI

The UI is server-rendered HTML in `conauth/web/templates/` with CSS in `conauth/web/static/style.css`. There is no frontend framework.

## Pages

| Route | Purpose |
| --- | --- |
| `GET /` | Lists configured MCP URLs and discovery links |
| `GET /admin` | Dashboard, or the login form if the cookie is missing |
| `POST /login` | Checks `CONAUTH_ADMIN_PASSWORD`. Rate-limited by IP and globally, with lockout |
| `POST /logout` | Clears the admin cookie |
| `GET /authorize` | Login, then consent |
| `POST /authorize` | Approve or deny |

The admin cookie is `conauth_admin`, HttpOnly, SameSite=Lax, 12 hours. It is marked Secure when `CONAUTH_PUBLIC_URL` starts with `https://`.

The process refuses to start unless `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` are set to unique values that meet the length checks in [deployment.md](deployment.md). Failed logins add a progressive delay. After repeated failures from one IP, that IP is locked out and later attempts return `429`.

## Dashboard contents

`GET /admin` refreshes `tools/list` for each upstream, then shows:

- MCP servers: id, transport, status, last error, public endpoint, tool names
- OAuth clients: name, client id, registration type, redirect URIs, revoke
- Active sessions: unexpired, unrevoked access tokens
- Audit log: last 100 events with time, client, server, tool or method, latency, status

Revoke actions:

- `POST /admin/clients/revoke` with `client_id` revokes the client and its tokens
- `POST /admin/sessions/{token_hash}/revoke` revokes that access token and its refresh family

## Audit log

`conauth/mcp/routes.py` records `tools/list` and `tools/call`. Successful static-token authentication is also recorded as method `static_token` with client id `static-token`. Stored fields are timestamp, client id, server id, method, tool name, latency, and status. Tool arguments, results, passwords, and tokens are not stored. The static token value is never written to the audit log or process logs.

## Consent details

The consent page shows client name, client id, redirect URI, resource, and scopes. If the redirect URI is localhost, it warns that the user should approve only a login they started.
