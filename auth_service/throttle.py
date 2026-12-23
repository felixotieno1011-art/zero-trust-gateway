"""Per-account login throttle. Redis errors propagate so login fails closed."""
import hashlib
import os

from auth_service.sessions import _redis

MAX_ATTEMPTS = int(os.getenv("LOGIN_MAX_FAILURES", "5"))
WINDOW_SECONDS = int(os.getenv("LOGIN_WINDOW_SECONDS", "900"))


def _key(email: str) -> str:
    return "login_attempts:" + hashlib.sha256(email.lower().encode()).hexdigest()


def register_attempt(email: str) -> int:
    """Count an attempt before checking the password, so parallel guesses can't slip by.

    Returns 0 if allowed, otherwise the seconds until the window ends.
    """
    key = _key(email)
    pipe = _redis().pipeline()
    pipe.set(key, 0, ex=WINDOW_SECONDS, nx=True)  # later attempts don't extend it
    pipe.incr(key)
    pipe.ttl(key)
    _, count, ttl = pipe.execute()
    return max(ttl, 1) if count > MAX_ATTEMPTS else 0


def clear_attempts(email: str) -> None:
    _redis().delete(_key(email))
