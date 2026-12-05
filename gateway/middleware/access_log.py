"""Structured access/audit log and request IDs (pure ASGI, outermost middleware).

One JSON line per request on stdout (logger "gateway.audit"):
  ts, request_id, event, outcome, blocked_by, client_ip, method, path,
  status, duration_ms, user_id, waf_rule

Never logged: query strings, bodies, Authorization/cookie headers. The path
is truncated and JSON-escaped, so a client cannot forge log lines.

Request IDs: a client-supplied X-Request-ID is kept only if it is 8-64 chars of
[A-Za-z0-9._-]; otherwise a fresh one is generated. The ID is returned in the
response and forwarded upstream so a request can be traced end to end.
"""
import json
import logging
import re
import sys
import time
import uuid
from datetime import datetime, timezone

from starlette.requests import Request

from gateway.middleware.rate_limit import _client_ip

_logger = logging.getLogger("gateway.audit")
if not _logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(_handler)
    _logger.setLevel(logging.INFO)
    _logger.propagate = False

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_SKIP_PATHS = {"/health"}  # container healthchecks would drown the log

AUTH_EVENTS = {
    "/auth/register": "auth.register",
    "/auth/login": "auth.login",
    "/auth/refresh": "auth.refresh",
    "/auth/logout": "auth.logout",
    "/me": "auth.me",
}


def classify(path: str, status: int, waf_rule: str | None):
    """Return (event, outcome, blocked_by) for a finished request."""
    event = AUTH_EVENTS.get(path, "request")
    outcome = "success" if status < 400 else "failure"

    blocked_by = None
    if status == 429:
        blocked_by = "rate_limit"
    elif status in (411, 413):
        blocked_by = "body_limit"
    elif status == 403 and waf_rule:
        blocked_by = "waf"
    elif status == 401 and event == "request":
        blocked_by = "auth"
    return event, outcome, blocked_by


class AccessLogMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        started = time.perf_counter()

        incoming = None
        for name, value in scope["headers"]:
            if name.lower() == b"x-request-id":
                incoming = value.decode("latin-1")
        rid = incoming if incoming and _REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex

        scope["headers"] = [
            (k, v) for k, v in scope["headers"] if k.lower() != b"x-request-id"
        ] + [(b"x-request-id", rid.encode())]
        scope.setdefault("state", {})["request_id"] = rid

        status = 500
        waf_rule = None

        async def send_wrapper(message):
            nonlocal status, waf_rule
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = list(message.get("headers", []))
                for k, v in headers:
                    if k.lower() == b"x-waf-blocked":
                        waf_rule = v.decode("latin-1")
                headers.append((b"x-request-id", rid.encode()))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            path = scope.get("path", "")
            if path not in _SKIP_PATHS:
                event, outcome, blocked_by = classify(path, status, waf_rule)
                record = {
                    "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    "request_id": rid,
                    "event": event,
                    "outcome": outcome,
                    "blocked_by": blocked_by,
                    "client_ip": _client_ip(Request(scope)),
                    "method": scope.get("method"),
                    "path": path[:200],
                    "status": status,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                    "user_id": scope.get("state", {}).get("user_id"),
                    "waf_rule": waf_rule,
                }
                _logger.info(json.dumps(record))
