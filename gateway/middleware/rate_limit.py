"""Redis sliding-window rate limiter for the gateway.

Buckets checked here (before auth):
- per-endpoint: strict limits for sensitive paths (login: 5/min, ...)
- per-IP:       default 100 requests / 60s

The per-user bucket (300/min) needs a verified identity, so it is enforced
in JWTAuthMiddleware using USER_LIMIT / check_and_record from this module.

Client IP: X-Forwarded-For is honoured ONLY when the socket peer is listed in
TRUSTED_PROXIES (comma-separated IPs/CIDRs). Otherwise the socket peer is used,
so clients cannot dodge limits by spoofing the header.
"""
import ipaddress
import logging
import os
import secrets
import time
from pathlib import Path

import redis
from dotenv import load_dotenv
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

load_dotenv(Path(__file__).resolve().parent.parent.parent / ".env")


log = logging.getLogger("gateway.rate_limit")


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

DEFAULT_WINDOW_SECONDS = 60

# (limit, window_seconds)
IP_LIMIT = (int(os.getenv("RATE_LIMIT_IP_PER_MIN", "100")), DEFAULT_WINDOW_SECONDS)
USER_LIMIT = (int(os.getenv("RATE_LIMIT_USER_PER_MIN", "300")), DEFAULT_WINDOW_SECONDS)

# Endpoint-specific overrides (path prefix -> (limit, window))
ENDPOINT_LIMITS = {
    "/auth/login": (5, 60),
    "/auth/refresh": (10, 60),
    "/auth/register": (5, 60),
    "/auth/logout": (10, 60),
}

PUBLIC_PATHS = {"/health"}


# ---------------------------------------------------------------------------
# Redis client (lazy singleton, short timeouts so a hung Redis can't stall us)
# ---------------------------------------------------------------------------

_redis_client: redis.Redis | None = None


def get_redis() -> redis.Redis:
    global _redis_client
    if _redis_client is None:
        url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        _redis_client = redis.Redis.from_url(
            url,
            decode_responses=True,
            socket_timeout=0.5,
            socket_connect_timeout=0.5,
        )
    return _redis_client


def reset_redis_client() -> None:
    """For tests: drop the cached client so a new one is created."""
    global _redis_client
    _redis_client = None


# ---------------------------------------------------------------------------
# Core algorithm (blocking; call via run_in_threadpool from async code)
# ---------------------------------------------------------------------------

def check_and_record(key: str, limit: int, window_seconds: int) -> tuple[bool, int, int]:
    """Sliding-window check. Returns (allowed, remaining, reset_seconds).

    The pipeline is MULTI/EXEC, so prune+add+count is atomic on the server.
    On Redis failure this fails open so the gateway stays up.
    """
    try:
        r = get_redis()
        now = time.time()
        member = f"{now}:{secrets.token_hex(4)}"

        pipe = r.pipeline()
        pipe.zremrangebyscore(key, 0, now - window_seconds)
        pipe.zadd(key, {member: now})
        pipe.zcard(key)
        pipe.expire(key, window_seconds + 1)
        results = pipe.execute()

        count = results[2]
        if count > limit:
            r.zrem(key, member)  # don't let rejected requests extend the block
            return False, 0, window_seconds
        return True, max(0, limit - count), window_seconds
    except redis.RedisError as exc:
        log.error("rate limiting disabled, Redis error: %r", exc)
        return True, limit, window_seconds


# ---------------------------------------------------------------------------
# Client IP
# ---------------------------------------------------------------------------

def _trusted_networks():
    nets = []
    for raw in os.getenv("TRUSTED_PROXIES", "").split(","):
        raw = raw.strip()
        if raw:
            try:
                nets.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                continue
    return nets


def _is_trusted(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    nets = _trusted_networks()
    if not nets or not _is_trusted(peer, nets):
        return peer

    xff = request.headers.get("x-forwarded-for", "")
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    # Walk right-to-left: the first hop NOT in our trusted set is the real client.
    for hop in reversed(hops):
        if not _is_trusted(hop, nets):
            return hop
    return hops[0] if hops else peer


def _endpoint_limit(path: str):
    """Return (prefix, (limit, window)) or None."""
    for prefix, cfg in ENDPOINT_LIMITS.items():
        if path.startswith(prefix):
            return prefix, cfg
    return None


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path in PUBLIC_PATHS:
            return await call_next(request)

        ip = _client_ip(request)

        checks = []  # (scope, key, limit, window), strictest first
        ep = _endpoint_limit(path)
        if ep:
            prefix, (limit, window) = ep
            checks.append(("endpoint", f"rl:endpoint:{prefix}:{ip}", limit, window))
        checks.append(("ip", f"rl:ip:{ip}", IP_LIMIT[0], IP_LIMIT[1]))

        headers_to_add: dict[str, str] = {}
        for scope, key, limit, window in checks:
            allowed, remaining, reset = await run_in_threadpool(
                check_and_record, key, limit, window
            )
            hdrs = {
                "X-RateLimit-Limit": str(limit),
                "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Reset": str(reset),
                "X-RateLimit-Scope": scope,
            }
            if not allowed:
                return JSONResponse(
                    {"error": "rate limit exceeded"},
                    status_code=429,
                    headers={**hdrs, "Retry-After": str(reset)},
                )
            if not headers_to_add:  # strictest allowed bucket reports its headers
                headers_to_add = hdrs

        response = await call_next(request)
        for k, v in headers_to_add.items():
            response.headers[k] = v
        return response
