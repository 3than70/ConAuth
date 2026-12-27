# Deployment

## Docker Compose

```bash
cp .env.example .env
cp conauth.example.yaml conauth.yaml
./scripts/generate-env.sh
docker compose up -d
```

`scripts/generate-env.sh` writes unique `CONAUTH_ADMIN_PASSWORD` and `CONAUTH_SECRET_KEY` values into `.env` when those fields are empty or still placeholders. Compose refuses to start if either variable is missing. The process itself also refuses to start unless both values are set, are not published defaults, and meet the length checks (admin password at least 12 characters, secret key at least 32).

Compose builds the local `Dockerfile`, publishes port 8080, mounts `./conauth.yaml` read-only at `/app/conauth.yaml`, and stores SQLite on the `conauth-data` volume.

The image runs as user `conauth`, listens on 8080, and health-checks `GET /health`. Missing secrets fail closed: the container exits instead of starting with defaults. The default config inside the image is `conauth.example.yaml`, which starts the demo stdio server.

PostgreSQL is optional:

```bash
docker compose --profile postgres up -d
```

Then set `CONAUTH_DATABASE_URL=postgresql+psycopg://conauth:conauth@db:5432/conauth`. The Compose `db` service is on the `postgres` profile only. The default Compose file does not attach ConAuth to that database until the URL is changed.

## HTTPS

Claude requires a public HTTPS URL on port 443. `Caddyfile.example` reverse-proxies `conauth.example.com` to `127.0.0.1:8080`. Set `CONAUTH_PUBLIC_URL` to the public HTTPS origin so discovery documents and token audiences match.

When `CONAUTH_PUBLIC_URL` is HTTPS, `CONAUTH_STATIC_TOKEN` is refused unless `CONAUTH_STATIC_TOKEN_BREAK_GLASS=true`. Prefer OAuth in production.

## Local Python

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp conauth.example.yaml conauth.yaml
export CONAUTH_PUBLIC_URL=http://127.0.0.1:8080
export CONAUTH_ADMIN_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(18))')"
export CONAUTH_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export CONAUTH_CONFIG=conauth.yaml
export CONAUTH_DATABASE_URL=sqlite:///./data/conauth.db
python3 -m conauth
```

stdio commands must exist on `PATH`. The example uses `python3`.

## Environment variables

Defined in `conauth/settings.py` and listed in `.env.example`:

| Variable | Default | Role |
| --- | --- | --- |
| `CONAUTH_PUBLIC_URL` | `http://localhost:8080` | Issuer and resource base |
| `CONAUTH_ADMIN_PASSWORD` | required | Login and consent. At least 12 characters, no published defaults |
| `CONAUTH_SECRET_KEY` | required | Signs the admin cookie. At least 32 characters, no published defaults |
| `CONAUTH_DATABASE_URL` | `sqlite:///./data/conauth.db` | SQLite or PostgreSQL |
| `CONAUTH_CONFIG` | auto | Path to YAML |
| `CONAUTH_STATIC_TOKEN` | empty | Optional Bearer bypass. At least 32 characters when set |
| `CONAUTH_STATIC_TOKEN_SERVERS` | empty | Required MCP server ids when a static token is set |
| `CONAUTH_STATIC_TOKEN_BREAK_GLASS` | false | Allows a static token when the public URL is HTTPS |
| `CONAUTH_HOST` / `CONAUTH_PORT` | `0.0.0.0` / `8080` | Bind address |
| `CONAUTH_ACCESS_TOKEN_TTL` | `3600` | Access token seconds |
| `CONAUTH_REFRESH_TOKEN_TTL` | 30 days | Refresh token seconds |
| `CONAUTH_AUTH_CODE_TTL` | `600` | Authorization code seconds |
| `CONAUTH_ALLOWED_ORIGINS` | empty | Extra MCP Origin allowlist |
| `CONAUTH_NON_PRODUCTION` | false | Enables test-only CIMD flags on HTTP public URLs |
| `CONAUTH_CIMD_ALLOW_HTTP` | false | Test-only CIMD over HTTP. Ignored unless non-production HTTP mode |
| `CONAUTH_CIMD_ALLOW_PRIVATE` | false | Test-only CIMD to private hosts. Ignored unless non-production HTTP mode |
| `CONAUTH_LOGIN_IP_LIMIT` | `10` | `POST /login` attempts per IP per window |
| `CONAUTH_LOGIN_GLOBAL_LIMIT` | `50` | `POST /login` attempts globally per window |
| `CONAUTH_LOGIN_WINDOW_SECONDS` | `900` | Login rate-limit window |
| `CONAUTH_LOGIN_LOCKOUT_FAILURES` | `5` | Failed passwords from one IP before lockout |
| `CONAUTH_LOGIN_LOCKOUT_SECONDS` | `900` | Login lockout duration |
| `CONAUTH_LOGIN_DELAY_BASE` | `0.25` | Progressive delay base after failed logins |
| `CONAUTH_CIMD_FETCH_LIMIT` | `30` | CIMD fetches per window |
| `CONAUTH_CIMD_FETCH_WINDOW_SECONDS` | `60` | CIMD fetch window |

## CI

`.github/workflows/ci.yml` runs on push and pull request. Checkout initializes git with `--object-format=sha256` and fetches `refs/heads/<branch>`, because this remote uses SHA-256 object IDs. Jobs:

- `ruff check conauth tests`
- `pytest -q`
- `docker build -t conauth:ci .`
