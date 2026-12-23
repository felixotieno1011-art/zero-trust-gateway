"""Revoked session IDs, kept in Redis until their access tokens have expired.

Errors are deliberately not caught: callers must fail closed.
"""
import os

import redis

from auth_service.tokens import access_expire_seconds

_client = None


def _redis():
    global _client
    if _client is None:
        _client = redis.Redis.from_url(
            os.getenv("REDIS_URL", "redis://localhost:6379/0"),
            socket_timeout=0.5,
            socket_connect_timeout=0.5,
        )
    return _client


def revoke_sessions(sids) -> None:
    for sid in sids:
        if sid:
            _redis().set(f"revoked:{sid}", 1, ex=access_expire_seconds() + 60)


def is_revoked(sid: str) -> bool:
    return bool(_redis().exists(f"revoked:{sid}"))
