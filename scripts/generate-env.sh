#!/bin/sh
# Create .env with unique ConAuth secrets if they are missing or still placeholders.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
ENV_FILE="$ROOT/.env"
EXAMPLE="$ROOT/.env.example"

if [ ! -f "$ENV_FILE" ]; then
  cp "$EXAMPLE" "$ENV_FILE"
fi

python3 - "$ENV_FILE" <<'PY'
import pathlib
import secrets
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
placeholders = {
    "",
    "change-me",
    "change-me-now",
    "dev-secret",
    "dev-secret-change-me",
    "replace-me",
    "replace-with-a-long-random-string",
}

def current(name: str) -> str:
    for line in text.splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""

def replace(name: str, value: str) -> None:
    global text
    lines = []
    found = False
    for line in text.splitlines():
        if line.startswith(name + "="):
            lines.append(f"{name}={value}")
            found = True
        else:
            lines.append(line)
    if not found:
        lines.append(f"{name}={value}")
    text = "\n".join(lines) + "\n"

password = current("CONAUTH_ADMIN_PASSWORD")
secret = current("CONAUTH_SECRET_KEY")
if password in placeholders or len(password) < 12:
    replace("CONAUTH_ADMIN_PASSWORD", secrets.token_urlsafe(18))
if secret in placeholders or len(secret) < 32:
    replace("CONAUTH_SECRET_KEY", secrets.token_urlsafe(32))
path.write_text(text, encoding="utf-8")
print(f"Wrote unique secrets to {path}")
PY
