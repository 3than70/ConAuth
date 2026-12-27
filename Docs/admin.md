# Admin and consent UI

The UI is server-rendered HTML in `conauth/web/templates/` with CSS in `conauth/web/static/style.css`. There is no frontend framework.

## Pages

| Route | Purpose |
| --- | --- |
| `GET /` | Lists configured MCP URLs and discovery links |
| `GET /admin` | Dashboard, or the login form if the cookie is missing |
| `POST /login` | Checks `CONAUTH_ADMIN_PASSWORD` |
| `POST /logout` | Clears the admin cookie |
| `GET /authorize` | Login, then consent |
| `POST /authorize` | Approve or deny |

The admin cookie is `conauth_admin`, HttpOnly, SameSite=Lax, 12 hours. It is marked Secure when `CONAUTH_PUBLIC_URL` starts with `https://`.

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

`conauth/mcp/routes.py` records `tools/list` and `tools/call` only. Stored fields are timestamp, client id, server id, method, tool name, latency, and status. Tool arguments, results, passwords, and tokens are not stored.

## Consent details

The consent page shows client name, client id, redirect URI, resource, and scopes. If the redirect URI is localhost, it warns that the user should approve only a login they started.
