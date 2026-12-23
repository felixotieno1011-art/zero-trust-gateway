"""Token creation and session lifetime settings."""
import os
import secrets

from auth_service.jwt_utils import create_token, load_secret


def access_expire_seconds() -> int:
    return int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15")) * 60


def idle_timeout_seconds() -> int:
    """A session ends if it is not refreshed within this time."""
    return int(os.getenv("SESSION_IDLE_MINUTES", "30")) * 60


def max_session_seconds() -> int:
    """A session ends this long after login, however active it is."""
    return int(os.getenv("SESSION_MAX_DAYS", "7")) * 86400


def _new_jti() -> str:
    """Generate a unique token ID. Prevents same-second collisions."""
    return secrets.token_urlsafe(16)


def make_access_token(user_id: int, email: str, sid: str, expires_in: int) -> str:
    claims = {"sub": str(user_id), "email": email, "sid": sid, "type": "access", "jti": _new_jti()}
    return create_token(claims, load_secret(), expires_in_seconds=expires_in)


def make_refresh_token(user_id: int, sid: str, auth_time: int, expires_in: int) -> str:
    claims = {"sub": str(user_id), "sid": sid, "auth_time": auth_time, "type": "refresh", "jti": _new_jti()}
    return create_token(claims, load_secret(), expires_in_seconds=expires_in)
