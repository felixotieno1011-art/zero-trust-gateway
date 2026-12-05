"""Request body size limit (pure ASGI, runs just inside the access log).

- Content-Length above MAX_BODY_BYTES (default 1 MiB)  -> 413
- Malformed / negative Content-Length                  -> 400
- Chunked uploads (no declared length)                 -> 411
- Content-Length together with chunked encoding        -> 400 (request-smuggling shape)

The gateway buffers whole bodies in memory (WAF + proxy), so an explicit
upper bound is what stops a single request from exhausting RAM.
"""
import os

from starlette.responses import JSONResponse

DEFAULT_MAX_BODY_BYTES = 1024 * 1024


class BodyLimitMiddleware:
    def __init__(self, app, max_bytes: int | None = None):
        self.app = app
        self.max_bytes = (
            max_bytes
            if max_bytes is not None
            else int(os.getenv("MAX_BODY_BYTES", str(DEFAULT_MAX_BODY_BYTES)))
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        content_length = None
        chunked = False
        for name, value in scope["headers"]:
            lname = name.lower()
            if lname == b"content-length":
                content_length = value
            elif lname == b"transfer-encoding" and b"chunked" in value.lower():
                chunked = True

        error = None
        if chunked and content_length is not None:
            error = ("ambiguous request framing", 400)
        elif content_length is not None:
            try:
                size = int(content_length)
            except ValueError:
                size = -1
            if size < 0:
                error = ("invalid content-length", 400)
            elif size > self.max_bytes:
                error = ("request body too large", 413)
        elif chunked:
            error = ("content-length required", 411)

        if error:
            message, status = error
            return await JSONResponse({"error": message}, status_code=status)(scope, receive, send)

        await self.app(scope, receive, send)
