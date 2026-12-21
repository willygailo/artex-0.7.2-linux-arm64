#!/usr/bin/env bash
# Local-only operations helper for the unified ARTEX Docker stack.
# Zero GitHub/GHCR upstream calls — provides verified backups and health checks.
#
# Usage:
#   ./scripts/ops.sh doctor   # check .env perms, skills, Compose, containers, UID, UIs & validate.sh
#   ./scripts/ops.sh backup   # verified dump of artex-postgres, data/keys/, and ScopeSentry MongoDB
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_ROOT="$ROOT_DIR/backups"
ENV_FILE="$ROOT_DIR/.env"

log()  { printf '\033[1;34m[ops]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
err()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || { err "Required command not found: $1"; exit 1; }
}

read_env_value() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$file"
}

verify_archive() {
  local file="$1"
  case "$file" in
    *.tar.gz|*.tgz) tar -tzf "$file" >/dev/null ;;
    *.gz)           gzip -t "$file" ;;
  esac
}

cmd_backup() {
  need_cmd docker
  local ts dest pg_user pg_db pg_cid mongo_cid mongo_user mongo_pass helper_img
  ts="$(date +%Y%m%d-%H%M%S)"
  dest="$BACKUP_ROOT/$ts"
  mkdir -p "$dest"
  chmod 700 "$dest"

  pg_user="$(read_env_value "$ENV_FILE" "POSTGRES_USER")"; pg_user="${pg_user:-artex}"
  pg_db="$(read_env_value "$ENV_FILE" "POSTGRES_DB")";     pg_db="${pg_db:-artex}"

  pg_cid="$(docker ps -q -f name='^artex-postgres$' 2>/dev/null || true)"
  if [[ -n "$pg_cid" ]]; then
    log "Backing up artex-postgres ($pg_db)..."
    docker exec "$pg_cid" pg_dump -U "$pg_user" -d "$pg_db" | gzip -9 > "$dest/artex-unified-db.sql.gz"
    chmod 600 "$dest/artex-unified-db.sql.gz"
    verify_archive "$dest/artex-unified-db.sql.gz"
    ok "Verified artex-unified-db.sql.gz"
  else
    warn "artex-postgres is not running; skipping DB dump."
  fi

  if [[ -d "$ROOT_DIR/data/keys" ]]; then
    helper_img=""
    if [[ -n "$pg_cid" ]]; then
      helper_img="$(docker inspect --format '{{.Image}}' "$pg_cid" 2>/dev/null || echo '')"
    fi
    if [[ -n "$helper_img" ]]; then
      log "Backing up data/keys/ (read-only helper container)..."
      docker run --rm -v "$ROOT_DIR/data/keys:/from:ro" "$helper_img" \
        tar -czf - -C /from . > "$dest/artex-keys.tar.gz"
      chmod 600 "$dest/artex-keys.tar.gz"
      verify_archive "$dest/artex-keys.tar.gz"
      ok "Verified artex-keys.tar.gz"
    else
      warn "Could not resolve local Postgres image to archive data/keys/; start ARTEX first."
    fi
  else
    warn "No data/keys directory found; skipping key archive."
  fi

  mongo_cid="$(docker ps -q -f name='^scopesentry-mongodb$' 2>/dev/null || true)"
  if [[ -n "$mongo_cid" ]]; then
    mongo_user="$(read_env_value "$ENV_FILE" "MONGO_INITDB_ROOT_USERNAME")"
    mongo_pass="$(read_env_value "$ENV_FILE" "MONGO_INITDB_ROOT_PASSWORD")"
    if [[ -n "$mongo_user" && -n "$mongo_pass" ]]; then
      log "Backing up scopesentry-mongodb..."
      docker exec "$mongo_cid" mongodump \
        --username "$mongo_user" \
        --password "$mongo_pass" \
        --authenticationDatabase admin \
        --archive --gzip > "$dest/scopesentry-mongo.archive.gz"
      chmod 600 "$dest/scopesentry-mongo.archive.gz"
      verify_archive "$dest/scopesentry-mongo.archive.gz"
      ok "Verified scopesentry-mongo.archive.gz"
    else
      warn "ScopeSentry Mongo credentials missing in .env; skipping mongodump."
    fi
  else
    log "scopesentry-mongodb not running; skipping mongodump."
  fi

  ok "Backup complete: $dest"
  ls -lh "$dest"
}

cmd_doctor() {
  log "ARTEX Unified Doctor"
  echo "  arch: $(uname -m)"

  if [[ -f "$ENV_FILE" ]]; then
    local perms
    perms="$(stat -c '%a' "$ENV_FILE" 2>/dev/null || stat -f '%Lp' "$ENV_FILE" 2>/dev/null || echo '?')"
    if [[ "$perms" == "600" ]]; then
      ok ".env permissions: 600"
    else
      warn ".env permissions: $perms (recommend chmod 600 .env)"
    fi
    local u_ver u_prof
    u_ver="$(read_env_value "$ENV_FILE" "ARTEX_VERSION")"
    u_prof="$(read_env_value "$ENV_FILE" "COMPOSE_PROFILES")"
    echo "  ARTEX_VERSION=${u_ver:-0.3.15-unified}"
    echo "  COMPOSE_PROFILES=${u_prof:-<core only>}"
  else
    warn "Root .env not found (copy .env.example to .env and chmod 600 .env)"
  fi

  local skill_count
  skill_count="$(find "$ROOT_DIR/skills" -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l | tr -d ' ')"
  ok "Skills detected in ./skills/: $skill_count"

  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ok "Docker daemon reachable"
    (cd "$ROOT_DIR" && docker compose --profile browser --profile scopesentry --profile scan config --quiet) \
      && ok "Unified docker-compose.yml valid (all profiles)" \
      || err "Unified docker-compose.yml invalid"

    echo
    log "Container status:"
    (cd "$ROOT_DIR" && docker compose --profile browser --profile scopesentry ps) || true

    if docker ps -q -f name='^artex$' >/dev/null 2>&1 && [[ -n "$(docker ps -q -f name='^artex$')" ]]; then
      echo "  artex uid: $(docker exec artex id -u 2>/dev/null || echo '?')"
    fi
    if command -v curl >/dev/null 2>&1; then
      local a_code s_code
      a_code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1:8787/ 2>/dev/null || echo "down")"
      s_code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1:8082/ 2>/dev/null || echo "down")"
      echo "  ARTEX UI (:8787):       $a_code"
      echo "  ScopeSentry UI (:8082): $s_code"
    fi
  else
    warn "Docker daemon not reachable; skipped live container checks."
  fi

  if [[ -x "$ROOT_DIR/scripts/validate.sh" ]]; then
    echo
    log "Running scripts/validate.sh..."
    "$ROOT_DIR/scripts/validate.sh"
  fi
}

usage() {
  cat <<EOF
Usage: ./scripts/ops.sh <command>

Commands:
  doctor   Health, .env perms, Compose syntax, containers, UID & validation check
  backup   Verified local backup of artex-postgres, data/keys/, and ScopeSentry MongoDB
EOF
}

case "${1:-}" in
  doctor) cmd_doctor ;;
  backup) cmd_backup ;;
  -h|--help|"") usage ;;
  *) err "Unknown command: $1"; usage; exit 1 ;;
esac
