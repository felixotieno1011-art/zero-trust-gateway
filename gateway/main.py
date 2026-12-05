"""Zero-Trust Gateway: reverse proxy with rate limiting, WAF and JWT auth.

Middleware order (outermost first, as executed per request):
  1. RateLimitMiddleware — reject floods early
  2. WAFMiddleware       — block malicious payloads
  3. JWTAuthMiddleware   — verify identity (+ per-user rate limit)
  4. proxy to backend
"""
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from auth_service.jwt_utils import load_secret
from gateway.middleware.access_log import AccessLogMiddleware
from gateway.middleware.auth import JWTAuthMiddleware
from gateway.middleware.body_limit import BodyLimitMiddleware
from gateway.middleware.rate_limit import RateLimitMiddleware
from gateway.middleware.waf import WAFMiddleware

log = logging.getLogger("gateway")

AUTH_SERVICE_URL = os.getenv("AUTH_SERVICE_URL", "http://127.0.0.1:8001")
MOCK_A_URL = os.getenv("MOCK_A_URL", "http://127.0.0.1:9001")
MOCK_B_URL = os.getenv("MOCK_B_URL", "http://127.0.0.1:9002")

# Never forwarded upstream (RFC 7230 hop-by-hop headers + ones httpx recomputes)
_DROP_REQUEST_HEADERS = {
    "host", "content-length", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
}
_BODY_METHODS = ("POST", "PUT", "PATCH", "DELETE")

_client: httpx.AsyncClient | None = None


def _get_client() -> httpx.AsyncClient:
    """One shared client: connection pooling instead of a new one per request."""
    global _client
    if _client is None:
        _client = httpx.AsyncClient(
            timeout=10.0,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )
    return _client


async def _proxy(request: Request, target_base: str, path: str) -> Response:
    # `path` arrives URL-decoded. Refuse dot-segments and re-encode the rest so
    # %3F / %2e%2e can't change the upstream query or escape the backend's root.
    segments = path.lstrip("/").split("/")
    if any(seg in ("..", ".") for seg in segments):
        return JSONResponse({"error": "invalid path"}, status_code=400)

    url = f"{target_base.rstrip('/')}/{quote('/'.join(segments), safe='/')}"
    if request.url.query:
        url += f"?{request.url.query}"

    forward_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in _DROP_REQUEST_HEADERS
    }

    body = await request.body() if request.method in _BODY_METHODS else None

    try:
        resp = await _get_client().request(
            request.method, url, headers=forward_headers, content=body,
        )
    except httpx.RequestError as exc:
        log.error("upstream error for %s: %r", target_base, exc)
        return JSONResponse({"error": "upstream unavailable"}, status_code=502)

    if resp.status_code in (204, 304):
        return Response(status_code=resp.status_code)

    try:
        payload = resp.json()
    except Exception:
        payload = {"raw": resp.text}

    return JSONResponse(payload, status_code=resp.status_code)


async def health(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "gateway"})


async def auth_route(request: Request) -> Response:
    return await _proxy(request, AUTH_SERVICE_URL, request.path_params.get("path", ""))


async def me_route(request: Request) -> Response:
    return await _proxy(request, AUTH_SERVICE_URL, "me")


async def service_a_route(request: Request) -> Response:
    return await _proxy(request, MOCK_A_URL, request.path_params.get("path", ""))


async def service_b_route(request: Request) -> Response:
    return await _proxy(request, MOCK_B_URL, request.path_params.get("path", ""))


METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]

routes = [
    Route("/health", health, methods=["GET"]),
    Route("/auth/{path:path}", auth_route, methods=METHODS),
    Route("/me", me_route, methods=["GET"]),
    Route("/api/a/{path:path}", service_a_route, methods=METHODS),
    Route("/api/b/{path:path}", service_b_route, methods=METHODS),
]


@asynccontextmanager
async def lifespan(app: Starlette):
    load_secret()  # fail fast if JWT_SECRET is missing/short
    yield
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


app = Starlette(routes=routes, lifespan=lifespan)

# Last added runs first (outermost): rate limit -> WAF -> JWT.
app.add_middleware(JWTAuthMiddleware)
app.add_middleware(WAFMiddleware)
app.add_middleware(RateLimitMiddleware)

# Added last, so outermost: the access log wraps everything (it records 413/429/403
# too), then the body size limit runs before any body is buffered.
app.add_middleware(BodyLimitMiddleware)
app.add_middleware(AccessLogMiddleware)
