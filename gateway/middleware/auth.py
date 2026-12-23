"""JWT verification middleware for the gateway.

Public paths bypass verification. Everything else requires a valid Bearer
token. Verified identity reaches upstream services via X-User-Id / X-User-Email.
Client-supplied X-User-* headers are stripped on every path, public or not.

Special case: /me is proxied to the auth service, which parses the
Authorization header itself, so for that path we keep the header.

The per-user rate limit lives here because identity is only known after
verification (the rate-limit middleware runs earlier).
"""
from pathlib import Path

import redis
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")

from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from auth_service.jwt_utils import load_secret, verify_token
from auth_service.sessions import is_revoked
from gateway.middleware.rate_limit import USER_LIMIT, check_and_record


PUBLIC_PATHS = {
    "/health",
    "/auth/register",
    "/auth/login",
    "/auth/refresh",
    "/auth/logout",   # revokes a refresh token; no access token required
}

PASSTHROUGH_AUTH_PATHS = {"/me"}


def _is_public(path: str) -> bool:
    return path in PUBLIC_PATHS


def _preserves_auth_header(path: str) -> bool:
    return path in PASSTHROUGH_AUTH_PATHS


def _rewrite_headers(request: Request, *, drop_auth: bool, identity: tuple[str, str] | None):
    """Drop spoofable/consumed headers and optionally inject verified identity."""
    new_headers = []
    for name, value in request.scope["headers"]:
        lname = name.lower()
        if drop_auth and lname == b"authorization":
            continue
        if lname in (b"x-user-id", b"x-user-email"):
            continue
        new_headers.append((name, value))

    if identity:
        new_headers.append((b"x-user-id", identity[0].encode()))
        new_headers.append((b"x-user-email", identity[1].encode()))

    request.scope["headers"] = new_headers
    request.__dict__.pop("_headers", None)  # invalidate Starlette's cached Headers


class JWTAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        if _is_public(path):
            _rewrite_headers(request, drop_auth=False, identity=None)
            return await call_next(request)

        auth_header = request.headers.get("authorization", "")
        if not auth_header.lower().startswith("bearer "):
            return JSONResponse({"error": "missing bearer token"}, status_code=401)

        token = auth_header.split(" ", 1)[1].strip()

        try:
            payload = verify_token(token, load_secret())
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=401)
        except RuntimeError:
            return JSONResponse({"error": "server misconfigured"}, status_code=500)

        if payload.get("type") != "access":
            return JSONResponse({"error": "invalid token type"}, status_code=401)

        sub = payload.get("sub")
        if not sub:
            return JSONResponse({"error": "invalid token"}, status_code=401)

        sid = payload.get("sid")
        try:
            if not sid or await run_in_threadpool(is_revoked, sid):
                return JSONResponse({"error": "session revoked"}, status_code=401)
        except redis.RedisError:
            return JSONResponse({"error": "session store unavailable"}, status_code=503)

        user_id = str(sub)
        user_email = str(payload.get("email", ""))

        # Per-user rate limit (needs verified identity)
        limit, window = USER_LIMIT
        allowed, _, reset = await run_in_threadpool(
            check_and_record, f"rl:user:{user_id}", limit, window
        )
        if not allowed:
            return JSONResponse(
                {"error": "rate limit exceeded"},
                status_code=429,
                headers={
                    "Retry-After": str(reset),
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(reset),
                    "X-RateLimit-Scope": "user",
                },
            )

        request.state.user_id = user_id
        request.state.user_email = user_email

        _rewrite_headers(
            request,
            drop_auth=not _preserves_auth_header(path),
            identity=(user_id, user_email),
        )
        return await call_next(request)
