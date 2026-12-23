#!/usr/bin/env bash
set -e
if [ -f .env ] && grep -qE "^(REDIS_URL|PG)" .env; then
  echo ".env overrides the test settings, stopping"; exit 1
fi
grep -q 'getenv("REDIS_URL"' tests/conftest.py || { echo "conftest.py not patched, stopping"; exit 1; }
export PGHOST=localhost PGPORT=55432 PGUSER=postgres PGPASSWORD=postgres
export REDIS_URL=redis://localhost:6390/0 TRUSTED_PROXIES=127.0.0.1
export JWT_SECRET=$(python -c 'import secrets; print(secrets.token_urlsafe(48))')
docker exec zt-redis redis-cli ping
pg_isready
pytest -q -p no:cacheprovider
