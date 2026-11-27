#!/usr/bin/env bash
set -euo pipefail

# Restore IVMRP PostgreSQL database using pg_restore.
# Usage: ./deploy/restore_db.sh <backup_file.dump>

if [ $# -lt 1 ]; then
  echo "Usage: $0 <backup_file.dump>"
  exit 1
fi

IN_FILE="$1"
if [ ! -f "$IN_FILE" ]; then
  echo "Backup file not found: $IN_FILE"
  exit 1
fi

PG_CONTAINER="${PG_CONTAINER:-ivmrp-postgres}"
PG_USER="${POSTGRES_USER:-ivmrp}"
PG_DB="${POSTGRES_DB:-ivmrp}"

if command -v pg_restore >/dev/null 2>&1 && [ -n "${DATABASE_URL:-}" ]; then
  pg_restore --clean --if-exists --no-owner -d "$DATABASE_URL" "$IN_FILE"
else
  docker exec -i "$PG_CONTAINER" pg_restore -U "$PG_USER" -d "$PG_DB" --clean --if-exists --no-owner < "$IN_FILE"
fi

echo "Database restored from: $IN_FILE"
