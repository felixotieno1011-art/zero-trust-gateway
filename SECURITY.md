# Security Policy

## Protections

- **Passwords:** bcrypt hashes. Login is limited per IP and per account.
- **Sessions:** 15-minute access tokens, rotating refresh tokens, 30-minute idle
  timeout, 7-day maximum. Logout revokes the access token immediately.
- **Refresh reuse:** rotation is serialized per user; reuse ends all sessions.
- **Backend trust:** the gateway signs identity per service with a 30-second expiry.
  Backends hold only the public key.
- **WAF:** pattern-based SQL injection and XSS checks. Bodies it cannot inspect are rejected.
- **Proxy:** backend cookies are never stored or shared between users.
- **Network:** only the gateway publishes a port. Postgres and Redis are on internal networks.
- **CI:** tests, pip-audit, gitleaks and bandit.

## When Redis is down

- Session checks and logins are refused with 503.
- Request rate limits are skipped, and the error is logged.

## Known limitations

- The WAF can be bypassed and also blocks some ordinary text. Backends must still
  validate input and use parameterized queries.
- Someone who knows an email can lock that account's login for 15 minutes.
- Registration reveals whether an email is already registered.
- No role-based access control.
- No TLS termination; put the gateway behind HTTPS.
- Redis has no password; it relies on network isolation.
- The gateway and auth service share the JWT secret.
- No CORS support for browser apps on another domain.
- GET /auth/me always returns 401; use GET /me.

## Reporting a vulnerability

Use **Report a vulnerability** on the repository's Security tab. Please do not
open a public issue.
