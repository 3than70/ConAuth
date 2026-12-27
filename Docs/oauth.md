# OAuth 2.1

ConAuth implements its own authorization server in `conauth/oauth/`. Issuer is `CONAUTH_PUBLIC_URL` with the trailing slash removed.

## Discovery

| Endpoint | Spec |
| --- | --- |
| `GET /.well-known/oauth-protected-resource` | RFC 9728, resource = public URL |
| `GET /.well-known/oauth-protected-resource/mcp/{server_id}` | RFC 9728, resource = `{public_url}/mcp/{server_id}` |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 |
| `GET /.well-known/openid-configuration` | Same metadata, including `code_challenge_methods_supported: ["S256"]` |

Unauthenticated MCP calls return `401` with:

```
WWW-Authenticate: Bearer realm="conauth", resource_metadata="{public_url}/.well-known/oauth-protected-resource/mcp/{server_id}", scope="mcp:tools"
```

Authorization server metadata advertises `registration_endpoint`, `offline_access`, PKCE S256, and `client_id_metadata_document_supported: true`.

## Client registration

**Dynamic Client Registration.** `POST /register` accepts JSON with `redirect_uris`. Redirects must be HTTPS, or HTTP on `localhost`, `127.0.0.1`, or `::1`. Public clients use `token_endpoint_auth_method: none`. Confidential clients receive a secret.

**CIMD.** If `client_id` is an `http://` or `https://` URL, `conauth/oauth/cimd.py` fetches the metadata document. Production requires HTTPS, a path, and a global unicast address. The fetcher resolves DNS, rejects CGNAT (`100.64.0.0/10`) and other special-use ranges, connects to the pinned address with TLS hostname verification, re-checks the peer after connect, streams at most 64 KiB, requires a JSON Content-Type, ignores environment proxies, and rate-limits fetches. Authorize and token handlers validate the other request parameters before any CIMD fetch. `CONAUTH_CIMD_ALLOW_HTTP` and `CONAUTH_CIMD_ALLOW_PRIVATE` are ignored unless `CONAUTH_NON_PRODUCTION=true` and `CONAUTH_PUBLIC_URL` is HTTP. CIMD clients are stored as public clients. `private_key_jwt` is accepted in the document check and then treated as `none`; signed client assertions are not implemented.

## Authorization Code + PKCE

1. `GET /authorize` validates `response_type=code`, registered `redirect_uri`, and `code_challenge_method=S256`.
2. If the admin cookie is missing, the login page is shown.
3. After login, the consent page shows client name, client id, redirect URI, resource, and scopes. Localhost redirects get a warning.
4. Approve stores a hashed authorization code and redirects with `code` and `state`.
5. `POST /token` with `grant_type=authorization_code` checks PKCE, redirect URI, client, and resource, then issues tokens.

Scopes kept by the server: `mcp:tools` and `offline_access`. Access token lifetime defaults to 3600 seconds. Authorization codes default to 600 seconds.

## Resource indicators

The `resource` parameter is stored on the code and tokens. MCP requests accept a token when its resource is:

- `{public_url}/mcp/{server_id}`
- the public URL
- `{public_url}/mcp`

A token issued for another MCP path is rejected with `401`.

## Refresh and revocation

If the granted scope includes `offline_access`, `/token` also returns a refresh token. Refresh lifetime defaults to 30 days.

Refresh rotates the token: the old refresh token is revoked and a new pair is issued. Reuse of a rotated refresh token revokes the whole family, including access tokens.

`POST /revoke` implements RFC 7009 for access or refresh tokens.

## Login cookie

`POST /login` compares the password to `CONAUTH_ADMIN_PASSWORD` with a length-safe constant-time check and sets a signed `conauth_admin` cookie (`conauth/web/session.py`). The same password protects `/admin`. Login is rate-limited by IP and globally, with progressive delay and lockout after repeated failures.
