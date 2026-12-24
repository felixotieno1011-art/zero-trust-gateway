import httpx
import pytest

from auth_service import identity


def _call(services, headers):
    return httpx.get(f"{services['mock_a']}/hello", headers=headers, timeout=5)


def test_backend_rejects_unsigned_identity(services):
    assert _call(services, {"X-User-Id": "1"}).status_code == 401


def test_backend_takes_identity_from_the_signature(services):
    token = identity.sign("7", "a@b.co", "service-a")
    r = _call(services, {identity.HEADER: token, "X-User-Id": "99999"})
    assert r.status_code == 200
    assert r.json()["seen_user_id"] == "7"


@pytest.mark.parametrize("audience,ttl", [("service-b", 30), ("service-a", -1)])
def test_backend_rejects_other_audience_or_expired(services, audience, ttl):
    token = identity.sign("7", "a@b.co", audience, ttl)
    assert _call(services, {identity.HEADER: token}).status_code == 401


def test_backend_rejects_another_key(services, monkeypatch):
    monkeypatch.setenv("GATEWAY_SIGNING_KEY", identity.generate_keys()[0])
    token = identity.sign("7", "a@b.co", "service-a")
    assert _call(services, {identity.HEADER: token}).status_code == 401
