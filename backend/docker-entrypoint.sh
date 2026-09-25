#!/bin/sh
# VMR backend container entrypoint.
#
# The PostgreSQL migration MUST run before the server does. Without it the
# database has no CommandNonce / CommandResultReceipt / DeviceResultKey tables:
# every command dispatch 500s and every device result 401s, so remediation is
# entirely non-functional while the container reports itself as healthy.
#
# Fail-closed by construction:
#   - `set -eu` aborts on an unset DATABASE_URL and on any non-zero exit;
#   - a migration failure therefore NEVER falls through to `exec "$@"`, so the
#     container dies and `restart: unless-stopped` retries instead of serving
#     traffic against a half-migrated database;
#   - the runner's own exit 2 (PostgreSQL unreachable) is treated the same way.
#     It is not "retry the migration in place and start anyway": the backend's
#     whole command path depends on these tables existing.
set -eu

MIGRATIONS_DIR="${VMR_PG_MIGRATIONS_DIR:-/app/prisma/postgres-migrations}"
RUNNER="${VMR_PG_MIGRATION_RUNNER:-/app/dist-scripts/migrate-postgres.js}"
BASELINE="${VMR_PG_BASELINE:-${MIGRATIONS_DIR}/20260924000000_baseline/migration.sql}"

if [ "${VMR_SKIP_PG_MIGRATE:-0}" = "1" ]; then
  echo "vmr-entrypoint: VMR_SKIP_PG_MIGRATE=1 - skipping the PostgreSQL migration (operator override)" >&2
elif [ -z "${DATABASE_URL:-}" ]; then
  echo "vmr-entrypoint: refusing to start - DATABASE_URL is unset, so no migration can run" >&2
  exit 78
elif [ ! -f "${RUNNER}" ]; then
  echo "vmr-entrypoint: refusing to start - migration runner ${RUNNER} is missing from the image" >&2
  exit 78
else
  echo "vmr-entrypoint: applying PostgreSQL migrations from ${MIGRATIONS_DIR}"
  # No `|| true`, no `; node ...`: a non-zero exit here aborts the script.
  node "${RUNNER}" \
    --database-url "${DATABASE_URL}" \
    --dir "${MIGRATIONS_DIR}" \
    --baseline "${BASELINE}"
  echo "vmr-entrypoint: PostgreSQL migration complete"
fi

exec "$@"
