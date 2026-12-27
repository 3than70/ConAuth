"""CLI entry point: python -m conauth."""

from __future__ import annotations

import uvicorn

from conauth.settings import get_settings


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        "conauth.app:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        reload=False,
    )


if __name__ == "__main__":
    main()
