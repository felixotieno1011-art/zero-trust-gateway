# Progress Log

Development diary, oldest first. Test counts and rule counts are as of each day and are not kept up to date; see the README and SECURITY.md for the current state.

### Day 1 — Auth Service ✅
- [x] Starlette app with lifespan schema init
- [x] Custom HS256 JWT (stdlib only)
- [x] bcrypt password hashing (direct, no passlib)
- [x] PostgreSQL users + refresh_tokens tables
- [x] Endpoints: /health, /register, /login, /me
- [x] 8 attack tests verified (401/400/409 as appropriate)

### Day 2 — Token Lifecycle + Tests ✅
- [x] POST /refresh with token rotation
- [x] POST /logout with token revocation
- [x] jti added to prevent same-second collision
- [x] 21 pytest tests, all passing
- [x] Test DB with session-scoped fixtures
- [x] Uvicorn subprocess management in tests

### Day 3 — Reverse Proxy Gateway ✅
- [x] Starlette reverse proxy on port 8080
- [x] JWT verification middleware
- [x] Two mock backends (mock-service-a, mock-service-b)
- [x] Identity injection via X-User-Id / X-User-Email headers
- [x] Header spoofing prevention (strips incoming X-User-* headers)
- [x] Authorization stripping (backends never see raw JWTs)
- [x] 14 gateway tests, 35 total, all passing

### Day 4 — WAF (Web Application Firewall) ✅
- [x] Pattern-based SQLi detection (10 rules)
- [x] Pattern-based XSS detection (8 rules)
- [x] Score-based blocking (weight 2 = auto-block, weight 1 = corroborated)
- [x] Inspects query string + JSON body + raw body
- [x] Double URL-decode to catch encoding evasion
- [x] WAF runs before auth (blocks attacks without a valid token)
- [x] X-WAF-Blocked response header names the triggering rules
- [x] 19 new tests, 54 total, all passing

### Day 4 (continued) — Lifecycle fixes ✅
- [x] 19 WAF tests + 4 new gateway lifecycle tests
- [x] Fixed /auth/logout missing from gateway PUBLIC_PATHS
- [x] requirements.txt + sync-deps.sh for reproducible env recovery
- [x] 58 total tests passing

### Day 5 — Redis Rate Limiting ✅
- [x] Sliding-window rate limiter (Redis sorted sets)
- [x] Per-IP (100/min), per-user (300/min), per-endpoint limits
- [x] Stricter auth endpoint limits (login/register 5/min)
- [x] X-RateLimit-* headers on every non-public response
- [x] 429 responses include Retry-After
- [x] Fails open on Redis errors
- [x] 11 new tests, 69 total passing

### Day 6 — Docker Compose + Network Isolation + CI ✅
- [x] Multi-container stack via docker-compose.yml
- [x] Network isolation: edge-net (public), app-net + data-net (internal)
- [x] Non-root user in containers, health checks on every service
- [x] Databases never exposed to host
- [x] GitHub Actions CI: test job (69 tests) + docker job (end-to-end smoke test)
- [x] Fixed cross-environment issues: psql over TCP, DATABASE_URL urlparse,
      bcrypt in requirements.txt, python3 in docker job
- [x] Both CI jobs green

### Day 7 — Security Scans in CI ✅
- [x] pip-audit: dependency CVE scanning
- [x] gitleaks: secret scanning across full git history
- [x] bandit: Python static analysis (medium+ severity)
- [x] Weekly scheduled run to catch newly-disclosed CVEs
- [x] All 5 CI jobs green (test, docker, pip-audit, gitleaks, bandit)


### Day 8 — Hardening, audit log, WAF v2 ✅
- [x] Rate limiting works in Docker (Redis on its own network), trusted-proxy aware client IP
- [x] Per-user limit enforced after authentication
- [x] Atomic refresh rotation, hashed refresh tokens at rest, reuse detection, expired-token purge
- [x] Blocking work moved off the event loop; shared HTTP client; no internal errors returned to clients
- [x] Request body size limit (413/411), request IDs, structured JSON audit log
- [x] WAF v2: input normalisation, per-value scoring, credential fields skipped, header inspection
- [x] Dependencies split into runtime / dev and pinned; Dependabot enabled

### Day 8 — Hardening, audit log, WAF v2 ✅
- [x] Rate limiting works in Docker (Redis on its own network), trusted-proxy aware client IP
- [x] Per-user limit enforced after authentication
- [x] Atomic refresh rotation, hashed refresh tokens at rest, reuse detection, expired-token purge
- [x] Blocking work moved off the event loop; shared HTTP client; no internal errors returned to clients
- [x] Request body size limit (413/411), request IDs, structured JSON audit log
- [x] WAF v2: input normalisation, per-value scoring, credential fields skipped, header inspection
- [x] Dependencies split into runtime / dev and pinned; Dependabot enabled

### Day 9 — Docs and dependency updates ✅
- [x] README restructured: try-it walkthrough, configuration table, known limitations
- [x] SECURITY.md, docs/api.md and docs/architecture.md brought in line with the code
- [x] Dependabot pull requests reviewed and merged (httpx, uvicorn, bcrypt, redis, actions)
