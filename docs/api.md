# API Reference

All requests go through the gateway at http://localhost:8080.
Protected routes need the header Authorization: Bearer <access_token>.
Errors are JSON: {"error": "message"}.

## Endpoints

| Endpoint | Body | Success | Specific errors |
|---|---|---|---|
| GET /health | none | 200 | |
| POST /auth/register | email, password | 201 with id, email | 400, 409 |
| POST /auth/login | email, password | 200 with tokens | 400, 401, 429, 503 |
| POST /auth/refresh | refresh_token | 200 with new tokens | 400, 401, 503 |
| POST /auth/logout | refresh_token | 200 | 400, 404, 503 |
| GET /me | protected | 200 with id, email | 401, 503 |
| /api/a/..., /api/b/... | protected | backend response | 401, 502, 503 |

The token response holds access_token, refresh_token, token_type and expires_in.

## Sessions

- Access tokens last up to 15 minutes. Refresh before they expire.
- Each refresh token works once. Sending it again ends all of the user's sessions.
- A session ends after 30 minutes without a refresh, or 7 days after login.
- Logout ends that session, including its access token.
- Do not send two refreshes at once: the second counts as reuse.

## Request limits

| Status | Reason |
|---|---|
| 400 | Body not UTF-8, invalid JSON, or nested more than 32 levels |
| 403 | Blocked by the WAF (see the X-WAF-Blocked header) |
| 411 | Chunked upload without a length |
| 413 | Body over 64 KB (WAF limit) or over 1 MiB (gateway limit) |
| 429 | Too many requests; wait for the Retry-After seconds |

Per-IP limits each minute: login 5, register 5, refresh 10, logout 10, overall 100.
Each user also has 300 per minute. Each account allows 5 failed logins in 15 minutes.

## Response headers

- X-Request-ID identifies the request in the access log.
- X-RateLimit-Limit, -Remaining, -Reset and -Scope describe the current limit.

## Example

~~bash
curl -X POST http://localhost:8080/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"demo@example.com","password":"testpassword123"}'

TOKEN=$(curl -s -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"demo@example.com","password":"testpassword123"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

curl http://localhost:8080/api/a/hello -H "Authorization: Bearer $TOKEN"
~~
