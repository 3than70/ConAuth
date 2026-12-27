# Deployment

## Docker Compose

```bash
cp .env.example .env
cp conauth.example.yaml conauth.yaml
# Set CONAUTH_ADMIN_PASSWORD and CONAUTH_SECRET_KEY in .env
docker compose up -d
```

Compose builds the local `Dockerfile`, publishes port 8080, mounts `./conauth.yaml` read-only at `/app/conauth.yaml`, and stores SQLite on the `conauth-data` volume.

The image runs as user `conauth`, listens on 8080, and health-checks `GET /health`. The default config inside the image is `conauth.example.yaml`, which starts the demo stdio server.

PostgreSQL is optional:

```bash
docker compose --profile postgres up -d
```

Then set `CONAUTH_DATABASE_URL=postgresql+psycopg://conauth:conauth@db:5432/conauth`. The Compose `db` service is on the `postgres` profile only. The default Compose file does not attach ConAuth to that database until the URL is changed.

## HTTPS

Claude requires a public HTTPS URL on port 443. `Caddyfile.example` reverse-proxies `conauth.example.com` to `127.0.0.1:8080`. Set `CONAUTH_PUBLIC_URL` to the public HTTPS origin so discovery documents and token audiences match.

## Local Python

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp conauth.example.yaml conauth.yaml
export CONAUTH_PUBLIC_URL=http://127.0.0.1:8080
export CONAUTH_ADMIN_PASSWORD=change-me
export CONAUTH_SECRET_KEY=dev-secret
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
| `CONAUTH_ADMIN_PASSWORD` | `change-me` | Login and consent |
| `CONAUTH_SECRET_KEY` | `dev-secret-change-me` | Signs the admin cookie |
| `CONAUTH_DATABASE_URL` | `sqlite:///./data/conauth.db` | SQLite or PostgreSQL |
| `CONAUTH_CONFIG` | auto | Path to YAML |
| `CONAUTH_STATIC_TOKEN` | empty | Optional Bearer bypass |
| `CONAUTH_HOST` / `CONAUTH_PORT` | `0.0.0.0` / `8080` | Bind address |
| `CONAUTH_ACCESS_TOKEN_TTL` | `3600` | Access token seconds |
| `CONAUTH_REFRESH_TOKEN_TTL` | 30 days | Refresh token seconds |
| `CONAUTH_AUTH_CODE_TTL` | `600` | Authorization code seconds |
| `CONAUTH_ALLOWED_ORIGINS` | empty | Extra MCP Origin allowlist |
| `CONAUTH_CIMD_ALLOW_HTTP` | false | Test-only CIMD over HTTP |
| `CONAUTH_CIMD_ALLOW_PRIVATE` | false | Test-only CIMD to private hosts |

## CI

`.github/workflows/ci.yml` runs on push and pull request. Checkout initializes git with `--object-format=sha256` and fetches `refs/heads/<branch>`, because this remote uses SHA-256 object IDs. Jobs:

- `ruff check conauth tests`
- `pytest -q`
- `docker build -t conauth:ci .`
