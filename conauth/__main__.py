"""CLI entry point: python -m conauth."""

from __future__ import annotations

import sys

import uvicorn
from pydantic import ValidationError

from conauth.settings import get_settings


def main() -> None:
    try:
        settings = get_settings()
    except ValidationError as exc:
        print("ConAuth refused to start: required secrets are missing or invalid.", file=sys.stderr)
        print(exc, file=sys.stderr)
        raise SystemExit(1) from exc
    uvicorn.run(
        "conauth.app:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        reload=False,
        proxy_headers=True,
        forwarded_allow_ips=settings.trusted_proxies,
    )


if __name__ == "__main__":
    main()
