import asyncio

import httpx
from starlette.requests import Request

import gateway.main as gw


class Body(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def _proxy(headers=()):
    scope = {
        "type": "http", "method": "GET", "path": "/api/a/x", "query_string": b"",
        "headers": list(headers), "scheme": "http", "server": ("gw", 80),
    }

    async def receive():
        return {"type": "http.request", "body": b""}

    return asyncio.run(gw._proxy(Request(scope, receive), "http://backend", "x"))


def _backend(monkeypatch, status=200, headers=(), body=b""):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(status, headers=list(headers), stream=Body(body))

    client = gw._new_client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(gw, "_client", client)
    return seen


def test_body_and_headers_pass_through(monkeypatch):
    _backend(monkeypatch, 201, [
        ("content-type", "text/plain"), ("set-cookie", "a=1"), ("set-cookie", "b=2"),
        ("cache-control", "no-store"), ("connection", "x-internal"), ("x-internal", "secret"),
    ], b"plain text")
    resp = _proxy()
    assert (resp.status_code, resp.body) == (201, b"plain text")
    assert resp.headers["content-type"] == "text/plain"
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers.getlist("set-cookie") == ["a=1", "b=2"]
    assert "x-internal" not in resp.headers


def test_repeated_request_headers_are_kept(monkeypatch):
    seen = _backend(monkeypatch)
    _proxy([(b"x-tag", b"one"), (b"x-tag", b"two")])
    assert seen[0].headers.get_list("x-tag") == ["one", "two"]


def test_backend_cookies_are_not_shared_between_requests(monkeypatch):
    seen = _backend(monkeypatch, headers=[("set-cookie", "session=alice; Path=/")])
    _proxy()
    _proxy()
    assert "cookie" not in seen[1].headers


def test_redirect_does_not_expose_the_backend(monkeypatch):
    _backend(monkeypatch, 307, [("location", "http://backend/y")])
    assert _proxy().headers["location"] == "/api/a/y"
