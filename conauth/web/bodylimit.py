"""Reject request bodies that are larger than an endpoint needs."""

from __future__ import annotations

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

FORM_BODY_LIMIT = 64 * 1024


class BodyLimitMiddleware:
    """Cap bodies while they are read, so a chunked request is limited too."""

    def __init__(self, app: ASGIApp, mcp_limit: int, default_limit: int = FORM_BODY_LIMIT) -> None:
        self.app = app
        self.mcp_limit = mcp_limit
        self.default_limit = default_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.mcp_limit if scope["path"].startswith("/mcp/") else self.default_limit
        too_large = JSONResponse(
            {"error": "invalid_request", "error_description": "request body is too large"}, status_code=413
        )
        for name, value in scope["headers"]:
            if name == b"content-length" and value.isdigit() and int(value) > limit:
                await too_large(scope, receive, send)
                return

        received = 0
        rejected = False
        started = False

        async def limited_receive() -> Message:
            nonlocal received, rejected
            if rejected:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    rejected = True
                    if not started:
                        await too_large(scope, receive, send)
                    return {"type": "http.disconnect"}
            return message

        async def limited_send(message: Message) -> None:
            nonlocal started
            if rejected:
                return
            started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, limited_send)
        except Exception:
            # The app sees a disconnect once the body is refused; the 413 is already sent.
            if not rejected:
                raise
