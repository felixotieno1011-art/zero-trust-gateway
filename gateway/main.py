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
from http.cookiejar import DefaultCookiePolicy
from pathlib import Path
from urllib.parse import quote

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from auth_service import identity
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

# Connection-level headers, never forwarded in either direction
_HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade",
}
_DROP_REQUEST_HEADERS = _HOP_BY_HOP | {"host", "content-length", "accept-encoding", identity.HEADER}
# The gateway's own server sets date and server
_DROP_RESPONSE_HEADERS = _HOP_BY_HOP | {"content-length", "date", "server"}
_BODY_METHODS = ("POST", "PUT", "PATCH", "DELETE")

_client: httpx.AsyncClient | None = None


def _new_client(**kwargs) -> httpx.AsyncClient:
    client = httpx.AsyncClient(
        timeout=10.0,
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        **kwargs,
    )
    # The client is shared by all users, so it must never remember cookies.
    client.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))
    return client


def _get_client() -> httpx.AsyncClient:
    """One shared client: connection pooling instead of a new one per request."""
    global _client
    if _client is None:
        _client = _new_client()
    return _client


def _end_to_end(raw_headers, drop):
    """Filter (name, value) byte pairs, keeping order and repeats."""
    named = set()
    for name, value in raw_headers:
        if name.lower() == b"connection":
            named.update(t.strip().lower() for t in value.decode("latin-1").split(","))
    return [
        (name.lower(), value) for name, value in raw_headers
        if name.lower().decode("latin-1") not in drop | named
    ]


def _public_location(value: str, base: str, prefix: str) -> str:
    """Point a backend redirect at the gateway instead of the internal address."""
    if value == base or value.startswith(base + "/"):
        value = value[len(base):] or "/"
    if value.startswith("/") and not value.startswith("//"):
        return prefix + value
    return value


async def _proxy(request: Request, target_base: str, path: str,
                 audience: str | None = None) -> Response:
    # `path` arrives URL-decoded. Refuse dot-segments and re-encode the rest so
    # %3F / %2e%2e can't change the upstream query or escape the backend's root.
    segments = path.lstrip("/").split("/")
    if any(seg in ("..", ".") for seg in segments):
        return JSONResponse({"error": "invalid path"}, status_code=400)

    base = target_base.rstrip("/")
    url = f"{base}/{quote('/'.join(segments), safe='/')}"
    if request.url.query:
        url += f"?{request.url.query}"

    forward_headers = _end_to_end(request.headers.raw, _DROP_REQUEST_HEADERS)
    # Bytes pass through untouched, so only offer encodings the caller accepts.
    accept = request.headers.get("accept-encoding", "identity")
    forward_headers.append((b"accept-encoding", accept.encode("latin-1")))

    if audience:
        token = identity.sign(request.state.user_id, request.state.user_email, audience)
        forward_headers.append((identity.HEADER.encode(), token.encode()))

    body = await request.body() if request.method in _BODY_METHODS else None

    client = _get_client()
    try:
        upstream = client.build_request(request.method, url, headers=forward_headers, content=body)
        resp = await client.send(upstream, stream=True)
        try:
            content = b"".join([chunk async for chunk in resp.aiter_raw()])
        finally:
            await resp.aclose()
    except httpx.RequestError as exc:
        log.error("upstream error for %s: %r", target_base, exc)
        return JSONResponse({"error": "upstream unavailable"}, status_code=502)

    prefix = request.url.path.removesuffix("/" + path.lstrip("/")) if path else ""
    headers = []
    for name, value in _end_to_end(resp.headers.raw, _DROP_RESPONSE_HEADERS):
        if name == b"location":
            value = _public_location(value.decode("latin-1"), base, prefix).encode("latin-1")
        headers.append((name, value))

    # HEAD and 304 describe a body they do not send, so keep the backend's length.
    if request.method == "HEAD" or resp.status_code == 304:
        length = resp.headers.get("content-length")
    elif resp.status_code == 204:
        length = None
    else:
        length = str(len(content))
    if length is not None:
        headers.append((b"content-length", length.encode("latin-1")))

    response = Response(status_code=resp.status_code)
    response.body = content
    response.raw_headers = headers
    return response


async def health(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "gateway"})


async def auth_route(request: Request) -> Response:
    return await _proxy(request, AUTH_SERVICE_URL, request.path_params.get("path", ""))


async def me_route(request: Request) -> Response:
    return await _proxy(request, AUTH_SERVICE_URL, "me")


async def service_a_route(request: Request) -> Response:
    return await _proxy(request, MOCK_A_URL, request.path_params.get("path", ""), "service-a")


async def service_b_route(request: Request) -> Response:
    return await _proxy(request, MOCK_B_URL, request.path_params.get("path", ""), "service-b")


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
    identity.load_private_key()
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
