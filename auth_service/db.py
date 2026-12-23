"""PostgreSQL connection helpers using pg8000 (pure Python)."""
import hashlib
import os
from contextlib import contextmanager
from typing import Iterator
from urllib.parse import urlparse

import pg8000.native


def _conn_kwargs() -> dict:
    url = os.getenv("DATABASE_URL", "postgresql://localhost/gateway_db")
    parsed = urlparse(url)
    if parsed.scheme not in ("postgresql", "postgres"):
        raise RuntimeError("DATABASE_URL must use postgresql:// or postgres://")

    kwargs = {
        "user": parsed.username or os.getenv("PGUSER") or os.getenv("USER", "postgres"),
        "host": parsed.hostname or "localhost",
        "database": (parsed.path or "/gateway_db").lstrip("/"),
    }
    if parsed.port:
        kwargs["port"] = parsed.port
    if parsed.password:
        kwargs["password"] = parsed.password
    return kwargs


@contextmanager
def get_conn() -> Iterator[pg8000.native.Connection]:
    conn = pg8000.native.Connection(**(_conn_kwargs()))
    try:
        yield conn
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token TEXT UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS sid TEXT;
"""


def init_schema() -> None:
    with get_conn() as conn:
        for statement in SCHEMA.split(";"):
            stmt = statement.strip()
            if stmt:
                conn.run(stmt)


# ---------------------------------------------------------------------------
# Refresh token operations
# Tokens are stored as SHA-256 digests: a DB leak must not yield usable tokens.
# (The `token` column now holds the digest.)
# ---------------------------------------------------------------------------

def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def store_refresh_token(conn, user_id: int, token: str, expires_at, sid: str) -> None:
    conn.run(
        "INSERT INTO refresh_tokens (user_id, token, expires_at, sid) VALUES (:uid, :tok, :exp, :sid)",
        uid=user_id,
        tok=_digest(token),
        exp=expires_at,
        sid=sid,
    )


def consume_refresh_token(conn, token: str):
    """Atomically delete a refresh token and return (user_id, expires_at),
    or None if it does not exist. Two concurrent callers cannot both win."""
    rows = conn.run(
        "DELETE FROM refresh_tokens WHERE token = :tok RETURNING user_id, expires_at",
        tok=_digest(token),
    )
    return rows[0] if rows else None


def revoke_session(conn, user_id: int, sid: str) -> bool:
    rows = conn.run(
        "DELETE FROM refresh_tokens WHERE user_id = :uid AND sid = :sid RETURNING id",
        uid=user_id,
        sid=sid,
    )
    return bool(rows)


def revoke_all_user_tokens(conn, user_id: int) -> list:
    """Delete every refresh token for a user. Returns their session IDs."""
    rows = conn.run(
        "DELETE FROM refresh_tokens WHERE user_id = :uid RETURNING sid",
        uid=user_id,
    )
    return [row[0] for row in rows]


def purge_expired_tokens(conn) -> int:
    rows = conn.run("DELETE FROM refresh_tokens WHERE expires_at < NOW() RETURNING id")
    return len(rows)
