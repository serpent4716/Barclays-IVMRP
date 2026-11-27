#!/usr/bin/env bash
set -euo pipefail

# Backup IVMRP PostgreSQL database using pg_dump (custom format).
# Usage: ./deploy/backup_db.sh [output_file]

BACKUP_DIR="${BACKUP_DIR:-./data/backups}"
mkdir -p "$BACKUP_DIR"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="${1:-${BACKUP_DIR}/ivmrp_${TIMESTAMP}.dump}"

PG_CONTAINER="${PG_CONTAINER:-ivmrp-postgres}"
PG_USER="${POSTGRES_USER:-ivmrp}"
PG_DB="${POSTGRES_DB:-ivmrp}"

if command -v pg_dump >/dev/null 2>&1 && [ -n "${DATABASE_URL:-}" ]; then
  pg_dump "$DATABASE_URL" -Fc -f "$OUT_FILE"
else
  docker exec "$PG_CONTAINER" pg_dump -U "$PG_USER" -d "$PG_DB" -Fc > "$OUT_FILE"
fi

echo "Backup written to: $OUT_FILE"
