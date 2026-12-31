# OAuth 2.1

ConAuth implements its own authorization server in `conauth/oauth/`. Issuer is `CONAUTH_PUBLIC_URL` with the trailing slash removed.

## Discovery

| Endpoint | Spec |
| --- | --- |
| `GET /.well-known/oauth-protected-resource` | RFC 9728, resource = public URL |
| `GET /.well-known/oauth-protected-resource/mcp/{server_id}` | RFC 9728, resource = `{public_url}/mcp/{server_id}` |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 |
| `GET /.well-known/openid-configuration` | `404`. OIDC is not implemented |

Unauthenticated MCP calls return `401` with:

```
WWW-Authenticate: Bearer realm="conauth", resource_metadata="{public_url}/.well-known/oauth-protected-resource/mcp/{server_id}", scope="mcp:tools"
```

Authorization server metadata advertises `registration_endpoint`, `offline_access`, PKCE S256, and `client_id_metadata_document_supported: true`.

## Client registration

**Dynamic Client Registration.** `POST /register` accepts JSON with `redirect_uris`. Redirects must be HTTPS, or HTTP on `localhost`, `127.0.0.1`, or `::1`. Userinfo, backslashes, default ports, uppercase or non-ASCII hosts, and `.` / `..` path segments are rejected. A client can register up to 20 redirect URIs of 2048 characters. Public clients use `token_endpoint_auth_method: none`. Confidential clients receive a secret. `grant_types` must be a subset of `authorization_code` and `refresh_token`, and must include `authorization_code`. Registration is rate-limited by IP and globally. At most `CONAUTH_DCR_MAX_CLIENTS` registrations wait for an approval: a new one replaces the oldest. They are deleted after `CONAUTH_UNUSED_CLIENT_TTL`. An approved client expires when it has been idle for the refresh token lifetime. Approving access, exchanging a code, and refreshing a token all count as use.

**CIMD.** If `client_id` is an `http://` or `https://` URL, `conauth/oauth/cimd.py` fetches the metadata document, once the admin has signed in. The client is stored when the admin approves it, and `/token` uses that stored copy without fetching anything. Production requires HTTPS, a path, and a global unicast address. The fetcher resolves DNS in a separate thread with a 3-second limit, rejects CGNAT (`100.64.0.0/10`) and other special-use ranges, connects to the pinned address with TLS hostname verification, re-checks the peer after connect, streams at most 64 KiB, requires a JSON Content-Type, ignores environment proxies, and rate-limits fetches. The authorize handler validates the other request parameters before any CIMD fetch. `CONAUTH_CIMD_ALLOW_HTTP` and `CONAUTH_CIMD_ALLOW_PRIVATE` are ignored unless `CONAUTH_NON_PRODUCTION=true` and `CONAUTH_PUBLIC_URL` is HTTP. CIMD clients are stored as public clients with `token_endpoint_auth_method: none`. A document that declares `private_key_jwt` is rejected, unless its `token_endpoint_auth_methods_supported` also lists `none`, as ChatGPT's does. The client then uses `none`, because ConAuth does not advertise `private_key_jwt`. Unsupported `grant_types` in the document are ignored, as Claude's document also lists `urn:ietf:params:oauth:grant-type:jwt-bearer`, but `authorization_code` must be present. Expired CIMD cache rows are deleted on read and during unused-client cleanup.

## Authorization Code + PKCE

1. `GET /authorize` validates `response_type=code`, registered `redirect_uri`, `code_challenge_method=S256`, PKCE challenge format (43–128 unreserved characters), and a `resource` bound to one `{public_url}/mcp/{server_id}`.
2. If the admin session is missing, the login page is shown. After login, the browser returns to the local `/authorize?...` path. When TOTP is enabled, a correct password is followed by `/login/totp` before consent.
3. The consent page shows client name, client id, registration type, redirect URI, full redirect host, resource, and scopes. Every DCR or CIMD client is marked unverified. Localhost redirects get an extra warning. The consent response CSP `form-action` includes the validated redirect origin so the browser can follow the callback redirect.
4. Approve stores a hashed authorization code and redirects with `code` and `state`. OAuth redirects send `Referrer-Policy: no-referrer`.
5. `POST /token` with `grant_type=authorization_code` checks PKCE, redirect URI, client, stored grant types, and resource, then issues tokens bound to that MCP server.

Scopes kept by the server: `mcp:tools` and `offline_access`. Access token lifetime defaults to 3600 seconds. Authorization codes default to 60 seconds.

Cookie-authenticated POSTs (`/login`, `/login/totp`, `/authorize`, `/logout`, admin revoke, TOTP enrollment) require a CSRF token. A present Origin or Referer must match `CONAUTH_PUBLIC_URL`. Pages send `Referrer-Policy: no-referrer`, so Chrome form POSTs send `Origin: null` and no Referer; that opaque Origin is accepted when the CSRF token matches and `Sec-Fetch-Site` is not `cross-site` or `same-site`. A foreign Origin is still rejected. Login `next` must be a relative path starting with a single `/`, and only `/admin` or `/authorize?...` are accepted.

## Resource indicators

The `resource` parameter is required and stored on the code and tokens. MCP requests accept a token only when its resource is exactly `{public_url}/mcp/{server_id}` for that endpoint. The bare public URL and `{public_url}/mcp` are not wildcards.

## Refresh and revocation

`/token` also returns a refresh token when the client requests `offline_access`, or when its registration or CIMD document lists `refresh_token` in `grant_types`. A client that declares only `authorization_code` never gets one. A client that declares no `grant_types` must request `offline_access`. The consent page says when a client will stay connected. Refresh lifetime defaults to 30 days, counted again from each refresh, up to `CONAUTH_REFRESH_TOKEN_MAX_AGE` (90 days) after the approval. The client then needs a new approval.

ChatGPT declares `refresh_token` but requests only `mcp:tools`, the scope listed for the resource. The [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index.md) says an MCP server should not list `offline_access` there, and leaves the decision to issue a refresh token to the authorization server. The granted scope stays the one requested.

Authorization-code consume and refresh rotation use atomic updates (`used_at IS NULL` / `replaced_by IS NULL`). Reuse of an authorization code revokes tokens issued for that code. Refresh rotates the token: the old refresh token is revoked and a new pair is issued. Reuse of a rotated refresh token revokes the whole family, including access tokens.

`POST /revoke` implements RFC 7009. Revoking an access token also revokes its refresh family.

## Login cookie

`POST /login` compares the password to `CONAUTH_ADMIN_PASSWORD` with a length-safe constant-time check. If TOTP is off, it creates a server-side admin session. If TOTP is on, it sets a five-minute pending-login cookie and requires `POST /login/totp` before the session exists. The cookie is `conauth_admin`, HttpOnly, SameSite=Lax, 12 hours, and Secure when the public URL is HTTPS or the process is not in non-production mode. Login rotates the session. Logout revokes the server-side row and clears the cookie. The same password protects `/admin`. Login and TOTP attempts are rate-limited by IP, with progressive delay and lockout after repeated failures. See [admin.md](admin.md) for the global limit.
