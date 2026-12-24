[![CI](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/ci.yml)
[![Security Scan](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/security.yml/badge.svg)](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/security.yml)
![License](https://img.shields.io/badge/license-MIT-blue)

# Zero-Trust Identity & API Security Gateway

A reverse proxy that adds JWT authentication, a Web Application Firewall (WAF),
Redis-backed rate limiting and an access log in front of backend services.

> A learning/portfolio project with tests and CI, not a production-hardened product.

## Behaviour

| Situation | Result |
|---|---|
| No access token on a protected route | 401 |
| Logged-out or revoked session | 401 |
| More than 5 login attempts per minute from one IP | 429 |
| More than 5 failed logins for one account in 15 minutes | 429 |
| Attack pattern detected by the WAF | 403 |
| Body not UTF-8, invalid JSON, or nested more than 32 levels | 400 |
| Body over 64 KB | 413 |
| Rotated refresh token used again | 401, and all of that user's sessions end |

Sessions end after 30 minutes without a refresh, and 7 days after login.
Refresh only while the user is active.

Backends receive identity signed by the gateway (Ed25519) and reject unsigned requests.

## Quick start (Docker)

~~bash
git clone https://github.com/felixotieno1011-art/zero-trust-gateway.git
cd zero-trust-gateway
cat > .env <<ENV
JWT_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
POSTGRES_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')
ENV
docker compose build
docker compose run --rm --no-deps -T gateway python -m auth_service.identity >> .env
docker compose up -d
curl http://localhost:8080/health
~~

## Settings

| Variable | Default |
|---|---|
| ACCESS_TOKEN_EXPIRE_MINUTES | 15 |
| SESSION_IDLE_MINUTES | 30 |
| SESSION_MAX_DAYS | 7 |
| LOGIN_MAX_FAILURES | 5 |
| LOGIN_WINDOW_SECONDS | 900 |
| RATE_LIMIT_IP_PER_MIN | 100 |
| RATE_LIMIT_USER_PER_MIN | 300 |
| MAX_BODY_BYTES | 1048576 |
| WAF_MAX_INSPECT_BYTES | 65536 |
| TRUSTED_PROXIES | empty |

With Docker Compose, set these under the service's environment in docker-compose.yml.

## Tests

Tests need their own Postgres and Redis, because they wipe data.

~~bash
docker run -d --name zt-pg -e POSTGRES_PASSWORD=postgres -p 55432:5432 postgres:16-alpine
docker run -d --name zt-redis -p 6390:6379 redis:7-alpine
pip install -r requirements-dev.txt
bash run_tests.sh
~~

## More

See [SECURITY.md](SECURITY.md) for the security model and known limitations.
