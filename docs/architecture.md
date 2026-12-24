# Architecture

## Services

~~
Client -> Gateway (8080) -> Auth service (8001) -> PostgreSQL
                         -> Mock A (9001)
                         -> Mock B (9002)
Gateway and Auth service -> Redis
~~

## Networks

| Network | Members |
|---|---|
| edge-net (public) | gateway |
| app-net (internal) | gateway, auth, mocks |
| data-net (internal) | auth, postgres |
| cache-net (internal) | gateway, auth, redis |

## Request flow

Outermost first: access log, body size limit, rate limit, WAF, JWT and session
check, proxy.

## Identity

The gateway verifies the access token and checks Redis for a revoked session.
It then signs the user's identity with Ed25519 for one backend, valid for 30
seconds. Backends verify it with the public key and ignore unsigned identity headers.
The auth service's /me verifies the access token itself.

## Sessions

Each login has a session ID carried in both tokens. Refresh rotation runs in one
database transaction that locks the user row. Logout and reuse detection record
revoked session IDs in Redis until their access tokens expire.

## Failure behaviour

If Redis is down, logins and session checks return 503. Rate limits are skipped
and the error is logged.

## Audit log

One JSON line per request on stdout (health checks excluded). Query strings,
bodies and credentials are never logged.

## Design choices

- Starlette and a small HS256 implementation avoid Rust builds that fail on Termux.
- Ed25519 uses the cryptography library, because the standard library lacks it.
- Sliding-window rate limits avoid bursts at window boundaries.
