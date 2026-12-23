"""Authentication service: register, login, refresh, logout, /me."""
import asyncio
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import bcrypt
import redis
from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from auth_service.db import (
    consume_refresh_token,
    get_conn,
    init_schema,
    purge_expired_tokens,
    revoke_all_user_tokens,
    revoke_session,
    store_refresh_token,
)
from auth_service.jwt_utils import load_secret, verify_token
from auth_service.schemas import ValidationError, validate_login, validate_register
from auth_service.sessions import is_revoked, revoke_sessions
from auth_service.throttle import clear_attempts, register_attempt
from auth_service.tokens import (
    access_expire_seconds,
    make_access_token,
    make_refresh_token,
    idle_timeout_seconds,
    max_session_seconds,
)

load_dotenv()

log = logging.getLogger("auth_service")

BCRYPT_ROUNDS = int(os.getenv("BCRYPT_ROUNDS", "12"))
# A correctly signed refresh token that is no longer stored was already used,
# logged out or purged. Treat the replay as possible theft: end all sessions.
REUSE_DETECTION = os.getenv("REFRESH_REUSE_DETECTION", "1") == "1"

# Verified against when the email is unknown, so login timing doesn't reveal
# which emails are registered.
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def hash_password(password: str) -> str:
    pw_bytes = password.encode("utf-8")[:72]
    return bcrypt.hashpw(pw_bytes, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        pw_bytes = password.encode("utf-8")[:72]
        return bcrypt.checkpw(pw_bytes, password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def _json_error(message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _internal_error(exc: Exception) -> JSONResponse:
    """Log details server-side; never return them to the client."""
    log.error("internal error", exc_info=exc)
    return _json_error("internal error", 500)


def _issue_tokens(conn, user_id: int, email: str, sid: str | None = None,
                  auth_time: int | None = None) -> dict:
    now = int(time.time())
    sid = sid or secrets.token_urlsafe(16)  # new session on login
    auth_time = auth_time or now
    left = auth_time + max_session_seconds() - now
    access_ttl = min(access_expire_seconds(), left)
    refresh_ttl = min(idle_timeout_seconds(), left)

    access = make_access_token(user_id, email, sid, access_ttl)
    refresh = make_refresh_token(user_id, sid, auth_time, refresh_ttl)
    expires_at = datetime.fromtimestamp(now + refresh_ttl, timezone.utc)
    store_refresh_token(conn, user_id, refresh, expires_at, sid)
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": access_ttl,
    }


# ---------------------------------------------------------------------------
# Blocking helpers (run via run_in_threadpool so they never stall the loop)
# ---------------------------------------------------------------------------

def _create_user(email: str, password_hash: str):
    """Return (id, email), or None if the email already exists."""
    with get_conn() as conn:
        try:
            rows = conn.run(
                "INSERT INTO users (email, password_hash) VALUES (:email, :ph) RETURNING id, email",
                email=email,
                ph=password_hash,
            )
        except Exception as exc:
            if "23505" in str(exc):  # unique_violation
                return None
            raise
    return rows[0]


def _find_user(email: str):
    with get_conn() as conn:
        rows = conn.run(
            "SELECT id, email, password_hash FROM users WHERE email = :email",
            email=email,
        )
    return rows[0] if rows else None


def _login_tokens(user_id: int, email: str) -> dict:
    with get_conn() as conn:
        return _issue_tokens(conn, user_id, email)


def _rotate_refresh(token: str, sub: str, sid: str, auth_time: int):
    """Returns (tokens, error_message). Exactly one of them is None."""
    try:
        user_id = int(sub)
    except (TypeError, ValueError):
        return None, "refresh token revoked or unknown"

    with get_conn() as conn:
        conn.run("BEGIN")
        try:
            result = _rotate_locked(conn, token, user_id, sid, auth_time)
            conn.run("COMMIT")
        except Exception:
            conn.run("ROLLBACK")
            raise
    return result


def _rotate_locked(conn, token: str, user_id: int, sid: str, auth_time: int):
    # The row lock makes rotations for one user run one at a time, so reuse
    # detection always sees a token that an earlier request has just issued.
    user_rows = conn.run("SELECT email FROM users WHERE id = :uid FOR UPDATE", uid=user_id)
    if not user_rows:
        return None, "user no longer exists"

    row = consume_refresh_token(conn, token)
    if not row:
        if REUSE_DETECTION:
            revoked = revoke_all_user_tokens(conn, user_id)
            revoke_sessions([*revoked, sid])
            log.warning("refresh token reuse: user=%s sessions_revoked=%d", user_id, len(revoked))
        return None, "refresh token revoked or unknown"

    _, expires_at = row
    if expires_at and expires_at < datetime.now(expires_at.tzinfo):
        return None, "refresh token expired"

    return _issue_tokens(conn, user_id, user_rows[0][0], sid, auth_time), None


def _logout(token: str) -> bool:
    """End the token's session. False if there is no such session."""
    try:
        payload = verify_token(token, load_secret())
        if payload.get("type") != "refresh":
            return False
        user_id, sid = int(payload["sub"]), payload["sid"]
    except (ValueError, KeyError, TypeError):
        return False

    with get_conn() as conn:
        conn.run("BEGIN")
        try:
            conn.run("SELECT id FROM users WHERE id = :uid FOR UPDATE", uid=user_id)
            found = revoke_session(conn, user_id, sid)
            if found:
                revoke_sessions([sid])  # if this fails, the delete rolls back
            conn.run("COMMIT")
        except Exception:
            conn.run("ROLLBACK")
            raise
    return found


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------

async def health(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


async def register(request: Request) -> JSONResponse:
    try:
        data = validate_register(await request.json())
    except ValidationError as exc:
        return _json_error(str(exc), 400)
    except Exception:
        return _json_error("invalid JSON body", 400)

    try:
        password_hash = await run_in_threadpool(hash_password, data["password"])
        row = await run_in_threadpool(_create_user, data["email"], password_hash)
    except Exception as exc:
        return _internal_error(exc)

    if row is None:
        return _json_error("email already registered", 409)

    user_id, email = row
    return JSONResponse({"id": user_id, "email": email}, status_code=201)


async def login(request: Request) -> JSONResponse:
    try:
        data = validate_login(await request.json())
    except ValidationError as exc:
        return _json_error(str(exc), 400)
    except Exception:
        return _json_error("invalid JSON body", 400)

    try:
        wait = await run_in_threadpool(register_attempt, data["email"])
    except redis.RedisError as exc:
        log.error("login throttle unavailable: %r", exc)
        return _json_error("login temporarily unavailable", 503)
    if wait:
        response = _json_error("too many attempts, try again later", 429)
        response.headers["Retry-After"] = str(wait)
        return response

    try:
        user = await run_in_threadpool(_find_user, data["email"])
        stored_hash = user[2] if user else _DUMMY_HASH
        ok = await run_in_threadpool(verify_password, data["password"], stored_hash)
        if not user or not ok:
            return _json_error("invalid credentials", 401)
        await run_in_threadpool(clear_attempts, data["email"])
        tokens = await run_in_threadpool(_login_tokens, user[0], user[1])
    except Exception as exc:
        return _internal_error(exc)

    return JSONResponse(tokens)


async def _read_refresh_token(request: Request):
    """Returns (token, error_response)."""
    try:
        body = await request.json()
    except Exception:
        return None, _json_error("invalid JSON body", 400)
    if not isinstance(body, dict):
        return None, _json_error("body must be a JSON object", 400)
    token = body.get("refresh_token")
    if not isinstance(token, str) or not token:
        return None, _json_error("refresh_token required", 400)
    return token, None


async def refresh(request: Request) -> JSONResponse:
    """Exchange a refresh token for a new access + refresh pair (rotation)."""
    token, err = await _read_refresh_token(request)
    if err:
        return err

    try:
        payload = verify_token(token, load_secret())
    except ValueError as exc:
        return _json_error(str(exc), 401)
    except RuntimeError as exc:
        log.error("misconfigured: %s", exc)
        return _json_error("server misconfigured", 500)

    if payload.get("type") != "refresh":
        return _json_error("invalid token type", 401)

    sid = payload.get("sid")
    auth_time = payload.get("auth_time")
    if not sid or not isinstance(auth_time, int) or time.time() >= auth_time + max_session_seconds():
        return _json_error("session expired, log in again", 401)

    try:
        tokens, error = await run_in_threadpool(_rotate_refresh, token, str(payload.get("sub", "")), sid, auth_time)
    except redis.RedisError:
        return _json_error("session store unavailable", 503)
    except Exception as exc:
        return _internal_error(exc)

    if error:
        return _json_error(error, 401)
    return JSONResponse(tokens)


async def logout(request: Request) -> JSONResponse:
    """Revoke a refresh token. Access tokens remain valid until they expire."""
    token, err = await _read_refresh_token(request)
    if err:
        return err

    try:
        found = await run_in_threadpool(_logout, token)
    except redis.RedisError:
        return _json_error("session store unavailable", 503)
    except Exception as exc:
        return _internal_error(exc)

    if not found:
        return _json_error("refresh token not found", 404)
    return JSONResponse({"status": "logged out"}, status_code=200)


async def me(request: Request) -> JSONResponse:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return _json_error("missing bearer token", 401)

    token = auth.split(" ", 1)[1].strip()
    try:
        payload = verify_token(token, load_secret())
    except ValueError as exc:
        return _json_error(str(exc), 401)
    except RuntimeError as exc:
        log.error("misconfigured: %s", exc)
        return _json_error("server misconfigured", 500)

    if payload.get("type") != "access":
        return _json_error("invalid token type", 401)

    sid = payload.get("sid")
    try:
        if not sid or await run_in_threadpool(is_revoked, sid):
            return _json_error("session revoked", 401)
    except redis.RedisError:
        return _json_error("session store unavailable", 503)

    try:
        return JSONResponse({"id": int(payload["sub"]), "email": payload.get("email")})
    except (KeyError, TypeError, ValueError):
        return _json_error("invalid token", 401)


def _purge() -> int:
    with get_conn() as conn:
        return purge_expired_tokens(conn)


async def _purge_loop():
    """Delete expired refresh tokens at startup and then hourly."""
    while True:
        try:
            removed = await run_in_threadpool(_purge)
            if removed:
                log.info("purged %d expired refresh tokens", removed)
        except Exception as exc:
            log.error("refresh token purge failed", exc_info=exc)
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(app: Starlette):
    load_secret()  # fail fast at startup if JWT_SECRET is missing/short
    init_schema()
    purge_task = asyncio.create_task(_purge_loop())
    try:
        yield
    finally:
        purge_task.cancel()


app = Starlette(
    routes=[
        Route("/health", health, methods=["GET"]),
        Route("/register", register, methods=["POST"]),
        Route("/login", login, methods=["POST"]),
        Route("/refresh", refresh, methods=["POST"]),
        Route("/logout", logout, methods=["POST"]),
        Route("/me", me, methods=["GET"]),
    ],
    lifespan=lifespan,
)
