# Deployment

## Docker Compose

```bash
cp .env.example .env
cp conauth.example.yaml conauth.yaml
./scripts/generate-env.sh
docker compose up -d
```

`scripts/generate-env.sh` writes unique `CONAUTH_ADMIN_PASSWORD`, `CONAUTH_SECRET_KEY`, and `POSTGRES_PASSWORD` values into `.env` when those fields are empty or still placeholders. The file is readable by its owner only. Compose refuses to start if the admin password or secret key is missing. The process itself also refuses to start unless both values are set, are not published defaults, and meet the length checks (admin password at least 12 characters, secret key at least 32).

The documented local quickstart uses `CONAUTH_PUBLIC_URL=http://localhost:8080` and `CONAUTH_NON_PRODUCTION=true`. That mode keeps HTTP and non-Secure cookies working on localhost. Production must set `CONAUTH_NON_PRODUCTION=false` and an `https://` public URL. Do not publish container port 8080 without TLS in front.

Compose builds the local `Dockerfile`, publishes `127.0.0.1:8080`, mounts `./conauth.yaml` read-only at `/app/conauth.yaml`, and stores SQLite on the `conauth-data` volume.

The image runs as user `conauth`, listens on 8080, and health-checks `GET /health`. Missing secrets fail closed: the container exits instead of starting with defaults. The default config inside the image is `conauth.example.yaml`, which starts the demo stdio server.

PostgreSQL is optional:

```bash
docker compose --profile postgres up -d
```

Then set `CONAUTH_DATABASE_URL=postgresql+psycopg://conauth:${POSTGRES_PASSWORD}@db:5432/conauth` using the generated password from `.env`. Compose requires `POSTGRES_PASSWORD` when the `postgres` profile starts `db`. The Compose `db` service is on the `postgres` profile only. The default Compose file does not attach ConAuth to that database until the URL is changed. Do not reuse a published default database password.

## HTTPS

Claude requires a public HTTPS URL on port 443. `Caddyfile.example` reverse-proxies `conauth.example.com` to `127.0.0.1:8080` and sets HSTS. Set `CONAUTH_PUBLIC_URL` to the public HTTPS origin so discovery documents and token audiences match. In production the process refuses an HTTP public URL, and admin cookies are Secure.

When `CONAUTH_PUBLIC_URL` is HTTPS, `CONAUTH_STATIC_TOKEN` is refused unless `CONAUTH_STATIC_TOKEN_BREAK_GLASS=true`. Prefer OAuth in production.

Port 8080 is the plain HTTP listener. Publish it only on localhost for the non-production quickstart, or keep it on a private interface behind the TLS proxy. Do not expose 8080 on a public network without TLS.

## Local Python

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp conauth.example.yaml conauth.yaml
export CONAUTH_PUBLIC_URL=http://127.0.0.1:8080
export CONAUTH_NON_PRODUCTION=true
export CONAUTH_ADMIN_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(18))')"
export CONAUTH_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export CONAUTH_CONFIG=conauth.yaml
export CONAUTH_DATABASE_URL=sqlite:///./data/conauth.db
python3 -m conauth
```

stdio commands must exist on `PATH`. The example uses `python3`. Local HTTP requires `CONAUTH_NON_PRODUCTION=true`.

## Environment variables

Defined in `conauth/settings.py` and listed in `.env.example`:

| Variable | Default | Role |
| --- | --- | --- |
| `CONAUTH_PUBLIC_URL` | `http://localhost:8080` | Issuer and resource base. Production requires `https://` |
| `CONAUTH_ADMIN_PASSWORD` | required | Login and consent. At least 12 characters, no published defaults. Optional TOTP is enrolled in `/admin` and stays off until then |
| `CONAUTH_SECRET_KEY` | required | Signs the admin session cookie. At least 32 characters, no published defaults |
| `CONAUTH_DATABASE_URL` | `sqlite:///./data/conauth.db` | SQLite or PostgreSQL. Published default DB passwords are refused |
| `CONAUTH_CONFIG` | auto | Path to YAML |
| `CONAUTH_STATIC_TOKEN` | empty | Optional Bearer bypass. At least 32 characters when set |
| `CONAUTH_STATIC_TOKEN_SERVERS` | empty | Required MCP server ids when a static token is set |
| `CONAUTH_STATIC_TOKEN_BREAK_GLASS` | false | Allows a static token when the public URL is HTTPS |
| `CONAUTH_HOST` / `CONAUTH_PORT` | `0.0.0.0` / `8080` | Bind address |
| `CONAUTH_ACCESS_TOKEN_TTL` | `3600` | Access token seconds |
| `CONAUTH_REFRESH_TOKEN_TTL` | 30 days | Refresh token seconds |
| `CONAUTH_REFRESH_TOKEN_MAX_AGE` | 90 days | Longest time a client stays connected after one approval |
| `CONAUTH_AUTH_CODE_TTL` | `60` | Authorization code seconds |
| `CONAUTH_ALLOWED_ORIGINS` | empty | Extra MCP Origin allowlist |
| `CONAUTH_NON_PRODUCTION` | false | Allows an HTTP public URL for local quickstart. Production must leave this false |
| `CONAUTH_CIMD_ALLOW_HTTP` | false | Test-only CIMD over HTTP. Ignored unless non-production HTTP mode |
| `CONAUTH_CIMD_ALLOW_PRIVATE` | false | Test-only CIMD to private hosts. Ignored unless non-production HTTP mode |
| `CONAUTH_TRUSTED_PROXIES` | `127.0.0.1,::1` | Reverse proxies whose `X-Forwarded-For` is trusted, as addresses or networks. Compose adds the private networks |
| `CONAUTH_LOGIN_IP_LIMIT` | `10` | `POST /login` attempts per IP per window |
| `CONAUTH_LOGIN_GLOBAL_LIMIT` | `50` | `POST /login` attempts per window before every attempt is slowed down. TOTP attempts are refused instead |
| `CONAUTH_LOGIN_WINDOW_SECONDS` | `900` | Login rate-limit window |
| `CONAUTH_LOGIN_LOCKOUT_FAILURES` | `5` | Failed passwords from one IP before lockout |
| `CONAUTH_LOGIN_LOCKOUT_SECONDS` | `900` | Login lockout duration |
| `CONAUTH_LOGIN_DELAY_BASE` | `0.25` | Progressive delay base after failed logins |
| TOTP attempt limits | same as login | `POST /login/totp` and enrollment confirm use the login numeric limits on a separate counter |
| `CONAUTH_CIMD_FETCH_LIMIT` | `30` | CIMD fetches per window |
| `CONAUTH_CIMD_FETCH_WINDOW_SECONDS` | `60` | CIMD fetch window |
| `CONAUTH_DCR_IP_LIMIT` | `10` | `POST /register` attempts per IP per window |
| `CONAUTH_DCR_GLOBAL_LIMIT` | `300` | `POST /register` attempts globally per window |
| `CONAUTH_DCR_WINDOW_SECONDS` | `3600` | DCR rate-limit window |
| `CONAUTH_DCR_MAX_CLIENTS` | `200` | Registrations that can wait for an approval |
| `CONAUTH_UNUSED_CLIENT_TTL` | 7 days | Expiry of registrations nobody approved |
| `CONAUTH_MCP_MAX_BODY_BYTES` | 4 MiB | Largest request body on `/mcp`. Other endpoints accept 64 KiB |
| `CONAUTH_MCP_SESSION_IDLE_SECONDS` | `1800` | Idle MCP session expiry |
| `CONAUTH_ALLOW_SECRET_EXPANSION` | false | Allows YAML to expand ConAuth secret variables |
| `POSTGRES_PASSWORD` | generated | Required for the Compose `postgres` profile |

## CI

`.github/workflows/ci.yml` runs on push and pull request. Checkout initializes git with `--object-format=sha256` and fetches `refs/heads/<branch>`, because this remote uses SHA-256 object IDs. Jobs:

- `ruff check conauth tests`
- `pytest -q`
- `docker build -t conauth:ci .`
