[![CI](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/ci.yml)
[![Security Scan](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/security.yml/badge.svg)](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/security.yml)
![License](https://img.shields.io/badge/license-MIT-blue)

# Zero-Trust Identity & API Security Gateway

A reverse proxy that puts JWT authentication, a Web Application Firewall (WAF),
Redis-backed rate limiting, request size limits and a structured audit log in
front of your backend services.

> **Status:** a learning/portfolio project with a real test suite and CI, not a
> production-hardened product. See [Known limitations](#known-limitations).

## What it does

Every request passes through these layers, outermost first:
Backends never see the internet. They only receive requests the gateway has
approved, carrying `X-User-Id` / `X-User-Email` derived from a verified token.

| Client sends... | What happens |
|---|---|
| Too many login attempts | `429 Too Many Requests` (login: 5/min per IP) |
| `' OR '1'='1` in a query string | `403 request blocked by WAF` |
| No JWT | `401 missing bearer token` |
| A valid JWT | Verified, identity injected, forwarded to the backend |
| A body over 1 MiB | `413 request body too large` |
| A refresh token reused after rotation | `401`, and **all** of that user's sessions are revoked |
| A spoofed `X-User-Id` header | Stripped; the backend sees only the verified identity |

## Quick start (Docker)

Requires Docker with Compose v2.

```bash
git clone https://github.com/felixotieno1011-art/zero-trust-gateway.git
cd zero-trust-gateway

# a JWT secret (32+ chars) and a database password
cat > .env <<EOF2
JWT_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
POSTGRES_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')
EOF2

docker compose up -d --build
sleep 15
curl http://localhost:8080/health
cat > README.md <<'EOF'
[![CI](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/ci.yml)
[![Security Scan](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/security.yml/badge.svg)](https://github.com/felixotieno1011-art/zero-trust-gateway/actions/workflows/security.yml)
![License](https://img.shields.io/badge/license-MIT-blue)

# Zero-Trust Identity & API Security Gateway

A reverse proxy that puts JWT authentication, a Web Application Firewall (WAF),
Redis-backed rate limiting, request size limits and a structured audit log in
front of your backend services.

> **Status:** a learning/portfolio project with a real test suite and CI, not a
> production-hardened product. See [Known limitations](#known-limitations).

## What it does

Every request passes through these layers, outermost first:
Backends never see the internet. They only receive requests the gateway has
approved, carrying `X-User-Id` / `X-User-Email` derived from a verified token.

| Client sends... | What happens |
|---|---|
| Too many login attempts | `429 Too Many Requests` (login: 5/min per IP) |
| `' OR '1'='1` in a query string | `403 request blocked by WAF` |
| No JWT | `401 missing bearer token` |
| A valid JWT | Verified, identity injected, forwarded to the backend |
| A body over 1 MiB | `413 request body too large` |
| A refresh token reused after rotation | `401`, and **all** of that user's sessions are revoked |
| A spoofed `X-User-Id` header | Stripped; the backend sees only the verified identity |

## Quick start (Docker)

Requires Docker with Compose v2.

```bash
git clone https://github.com/felixotieno1011-art/zero-trust-gateway.git
cd zero-trust-gateway

# a JWT secret (32+ chars) and a database password
cat > .env <<EOF2
JWT_SECRET=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')
POSTGRES_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(16))')
EOF2

docker compose up -d --build
sleep 15
curl http://localhost:8080/health

python3 - <<'EOF'
import re
s = open("README.md", encoding="utf-8").read()
m = re.search(r"## Progress Log\n(.*?)\n## Documentation\n", s, re.S)
assert m, "Could not find '## Progress Log' ... '## Documentation' in README.md. Nothing written."
log = m.group(1)

dup = ("### Day 4 — WAF + Lifecycle Fixes ✅\n"
       "- [x] WAF middleware with 10 SQLi + 8 XSS rules\n"
       "- [x] Score-based detection, double URL-decode\n"
       "- [x] WAF runs before auth (blocks without a valid token)\n")
assert dup in log, "Duplicate Day 4 block not found as expected. Nothing written."
log = log.replace(dup, "### Day 4 (continued) — Lifecycle fixes ✅\n")

log = log.rstrip() + """

### Day 9 — Docs and dependency updates ✅
- [x] README restructured: try-it walkthrough, configuration table, known limitations
- [x] SECURITY.md, docs/api.md and docs/architecture.md brought in line with the code
- [x] Dependabot pull requests reviewed and merged (httpx, uvicorn, bcrypt, redis, actions)
"""

header = ("# Progress Log\n\n"
          "Development diary, oldest first. Test counts and rule counts are as of each day and "
          "are not kept up to date; see the README and SECURITY.md for the current state.\n")
open("docs/progress-log.md", "w", encoding="utf-8").write(header + log)
print("wrote docs/progress-log.md")
