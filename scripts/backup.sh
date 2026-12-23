#!/usr/bin/env bash
# Consistent backup & integrity verification helper for Linux Docker ARTEX stack.
# Usage:
#   ./scripts/backup.sh                  # create backups/artex-<timestamp>/
#   ./scripts/backup.sh --verify <dir>   # verify SHA-256 manifest in <dir>
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "${1:-}" == "--verify" ]]; then
  target="${2:-}"
  if [[ -z "$target" || ! -f "$target/SHA256SUMS" ]]; then
    echo "Usage: $0 --verify <backup-dir>" >&2
    exit 1
  fi
  (cd "$target" && sha256sum -c SHA256SUMS)
  echo "[PASS] Backup integrity verified: $target"
  exit 0
fi

ts="$(date -u +%Y%m%dT%H%M%SZ)"
dest="${BACKUP_DIR:-$ROOT_DIR/backups}/artex-$ts"
mkdir -p "$dest"
chmod 700 "$dest"

pg_container="${POSTGRES_CONTAINER:-artex-postgres}"
pg_user="${POSTGRES_USER:-artex}"
pg_db="${POSTGRES_DB:-artex}"

if docker ps --format '{{.Names}}' | grep -qx "$pg_container"; then
  echo "Dumping PostgreSQL from $pg_container..."
  docker exec "$pg_container" pg_dump -U "$pg_user" -d "$pg_db" -Fc > "$dest/postgres.dump"
  chmod 600 "$dest/postgres.dump"
else
  echo "[WARN] Container $pg_container is not running; skipped pg_dump" >&2
fi

if [[ -d "$ROOT_DIR/data/artex" ]]; then
  echo "Archiving ./data/artex evidence store..."
  tar -czf "$dest/artex-data.tar.gz" -C "$ROOT_DIR/data" artex
  chmod 600 "$dest/artex-data.tar.gz"
fi

(
  cd "$dest"
  shopt -s nullglob
  files=(postgres.dump artex-data.tar.gz)
  if (( ${#files[@]} > 0 )); then
    sha256sum "${files[@]}" > SHA256SUMS
    chmod 600 SHA256SUMS
  fi
)

echo "[PASS] Backup created at $dest"
