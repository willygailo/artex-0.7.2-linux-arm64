#!/usr/bin/env bash
# Local-only operations helper for the unified ARTEX Docker stack.
# Zero GitHub/GHCR upstream calls — provides verified backups and health checks.
#
# Usage:
#   ./scripts/ops.sh doctor                                                          # health, .env perms, Compose (incl. lab), UID, jwt.key, MCPs, UIs & validate.sh
#   ./scripts/ops.sh backup [--no-artex-data] [--keep <N>] [--encrypt]                # verified dump (+ optional age/gpg encryption & SHA256SUMS)
#   ./scripts/ops.sh verify-backup <backup_dir>                                      # verify SHA256SUMS + ephemeral restore test (no prod writes)
#   ./scripts/ops.sh restore <backup_dir> [--yes] [--with-keys] [--with-data] [--with-mongo]  # dry-run verify by default; pass --yes to restore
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

prune_old_backups() {
  local keep="$1"
  local dirs=() d remove_count i
  [[ "$keep" -gt 0 ]] || return 0
  [[ -d "$BACKUP_ROOT" ]] || return 0
  while IFS= read -r d; do
    [[ -n "$d" ]] && dirs+=("$d")
  done < <(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d \( -name '[0-9]*-[0-9]*' -o -name 'artex-*' \) | sort)
  if [[ "${#dirs[@]}" -le "$keep" ]]; then
    return 0
  fi
  remove_count=$(( ${#dirs[@]} - keep ))
  for ((i = 0; i < remove_count; i++)); do
    rm -rf "${dirs[$i]}"
    log "Pruned old backup: ${dirs[$i]}"
  done
}

cmd_backup() {
  local include_artex_data=1 keep=0 encrypt=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --no-artex-data) include_artex_data=0 ;;
      --encrypt)       encrypt=1 ;;
      --keep)
        shift
        [[ $# -gt 0 && "$1" =~ ^[1-9][0-9]*$ ]] || { err "--keep requires a positive integer"; exit 2; }
        keep="$1"
        ;;
      --keep=*)
        keep="${1#--keep=}"
        [[ "$keep" =~ ^[1-9][0-9]*$ ]] || { err "--keep requires a positive integer"; exit 2; }
        ;;
      -h|--help) usage; exit 0 ;;
      *) err "Unknown backup option: $1"; usage; exit 2 ;;
    esac
    shift
  done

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

  helper_img=""
  if [[ -n "$pg_cid" ]]; then
    helper_img="$(docker inspect --format '{{.Image}}' "$pg_cid" 2>/dev/null || echo '')"
  fi

  if [[ -d "$ROOT_DIR/data/keys" ]]; then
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

  if [[ "$include_artex_data" == "1" ]]; then
    if [[ -d "$ROOT_DIR/data/artex" ]]; then
      if [[ -n "$helper_img" ]]; then
        log "Backing up data/artex/ (read-only helper container)..."
        docker run --rm -v "$ROOT_DIR/data/artex:/from:ro" "$helper_img" \
          tar -czf - -C /from . > "$dest/artex-data.tar.gz"
        chmod 600 "$dest/artex-data.tar.gz"
        verify_archive "$dest/artex-data.tar.gz"
        ok "Verified artex-data.tar.gz"
      else
        warn "Could not resolve local Postgres image to archive data/artex/; start ARTEX first."
      fi
    else
      log "No data/artex directory found; skipping runtime data archive."
    fi
  else
    log "Skipping data/artex/ (--no-artex-data)."
  fi

  mongo_cid="$(docker ps -q -f name='^scopesentry-mongodb$' 2>/dev/null || true)"
  if [[ -n "$mongo_cid" ]]; then
    mongo_user="$(read_env_value "$ENV_FILE" "MONGO_INITDB_ROOT_USERNAME")"
    mongo_pass="$(read_env_value "$ENV_FILE" "MONGO_INITDB_ROOT_PASSWORD")"
    if [[ -n "$mongo_user" && -n "$mongo_pass" ]]; then
      log "Backing up scopesentry-mongodb..."
      docker exec -i -e MONGO_DUMP_PASS="$mongo_pass" -e MONGO_DUMP_USER="$mongo_user" "$mongo_cid" sh -c '
        cfg="$(mktemp)"
        trap "rm -f \"$cfg\"" EXIT
        chmod 600 "$cfg"
        printf "password: %s\n" "$MONGO_DUMP_PASS" > "$cfg"
        exec mongodump --username "$MONGO_DUMP_USER" --authenticationDatabase admin --config "$cfg" --archive --gzip
      ' > "$dest/scopesentry-mongo.archive.gz"
      chmod 600 "$dest/scopesentry-mongo.archive.gz"
      verify_archive "$dest/scopesentry-mongo.archive.gz"
      ok "Verified scopesentry-mongo.archive.gz"
    else
      warn "ScopeSentry Mongo credentials missing in .env; skipping mongodump."
    fi
  else
    log "scopesentry-mongodb not running; skipping mongodump."
  fi

  if [[ "$encrypt" == "1" ]]; then
    if command -v age >/dev/null 2>&1 && [[ -n "${ARTEX_AGE_RECIPIENT:-}" ]]; then
      log "Encrypting backup archives with age..."
      for f in "$dest"/*.gz; do
        [[ -f "$f" ]] || continue
        age -r "$ARTEX_AGE_RECIPIENT" -o "${f}.age" "$f" && rm -f "$f"
        chmod 600 "${f}.age"
      done
      ok "Encrypted archives with age"
    elif command -v gpg >/dev/null 2>&1 && [[ -n "${ARTEX_BACKUP_PASSPHRASE:-}" ]]; then
      log "Encrypting backup archives with gpg (symmetric, passphrase via fd 3)..."
      for f in "$dest"/*.gz; do
        [[ -f "$f" ]] || continue
        printf '%s' "$ARTEX_BACKUP_PASSPHRASE" | gpg --batch --yes --symmetric --cipher-algo AES256 --passphrase-fd 0 -o "${f}.gpg" "$f"
        rm -f "$f"
        chmod 600 "${f}.gpg"
      done
      ok "Encrypted archives with gpg"
    else
      err "--encrypt requires either (age + ARTEX_AGE_RECIPIENT) or (gpg + ARTEX_BACKUP_PASSPHRASE)"
      exit 1
    fi
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dest" && sha256sum -- * > SHA256SUMS && chmod 600 SHA256SUMS)
    ok "Wrote SHA256SUMS"
  fi

  if [[ "$keep" -gt 0 ]]; then
    prune_old_backups "$keep"
  fi

  ok "Backup complete: $dest"
  ls -lh "$dest"
}

cmd_verify_backup() {
  local src="${1:-}"
  [[ -n "$src" && -d "$src" ]] || { err "Usage: ops.sh verify-backup <backup_dir>"; exit 2; }
  log "Verifying backup integrity in $src..."
  if [[ -f "$src/SHA256SUMS" ]]; then
    (cd "$src" && sha256sum -c SHA256SUMS)
    ok "SHA256SUMS passed"
  else
    warn "No SHA256SUMS present (older backup format)"
  fi
  local db_file="$src/artex-unified-db.sql.gz"
  if [[ -f "$db_file" ]]; then
    verify_archive "$db_file"
    ok "Valid archive: artex-unified-db.sql.gz"
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      local pg_img tmp_name="artex-pg-verify-$$"
      pg_img="$(docker inspect --format '{{.Image}}' artex-postgres 2>/dev/null || echo 'postgres:16-alpine')"
      log "Running ephemeral restore check in $tmp_name (--network none)..."
      cleanup_verify() { docker rm -f "$tmp_name" >/dev/null 2>&1 || true; }
      trap cleanup_verify RETURN
      docker run -d --name "$tmp_name" --network none \
        -e POSTGRES_USER=verify -e POSTGRES_PASSWORD=verify -e POSTGRES_DB=artex_verify \
        "$pg_img" >/dev/null
      local i
      for i in $(seq 1 20); do
        if docker exec "$tmp_name" pg_isready -U verify -d artex_verify >/dev/null 2>&1; then
          break
        fi
        sleep 1
      done
      gunzip -c "$db_file" | docker exec -i "$tmp_name" psql -v ON_ERROR_STOP=1 -U verify -d artex_verify >/dev/null
      docker exec "$tmp_name" psql -U verify -d artex_verify -c \
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_name IN ('tasks','findings','task_reports','roe_audit_log') ORDER BY table_name;"
      ok "Ephemeral Postgres restore test passed"
    else
      warn "Docker daemon unavailable; skipped ephemeral DB restore test."
    fi
  else
    log "No plaintext artex-unified-db.sql.gz found (encrypted backups verified via SHA256SUMS only)."
  fi
}

cmd_restore() {
  local src="" confirm=0 with_keys=0 with_data=0 with_mongo=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --yes)        confirm=1 ;;
      --with-keys)  with_keys=1 ;;
      --with-data)  with_data=1 ;;
      --with-mongo) with_mongo=1 ;;
      -h|--help)    usage; exit 0 ;;
      -*)           err "Unknown restore option: $1"; usage; exit 2 ;;
      *)
        if [[ -z "$src" ]]; then
          src="$1"
        else
          err "Unexpected extra argument: $1"; usage; exit 2
        fi
        ;;
    esac
    shift
  done

  [[ -n "$src" ]] || { err "restore requires <backup_dir>"; usage; exit 2; }
  [[ -d "$src" ]] || { err "Backup directory not found: $src"; exit 1; }

  local db_file="$src/artex-unified-db.sql.gz"
  local keys_file="$src/artex-keys.tar.gz"
  local data_file="$src/artex-data.tar.gz"
  local mongo_file="$src/scopesentry-mongo.archive.gz"

  log "Verifying backup archives in $src..."
  local found=0
  if [[ -f "$db_file" ]]; then
    verify_archive "$db_file"
    ok "Valid archive: artex-unified-db.sql.gz"
    found=$((found + 1))
  fi
  if [[ "$with_keys" == "1" ]]; then
    [[ -f "$keys_file" ]] || { err "Requested --with-keys but missing: $keys_file"; exit 1; }
    verify_archive "$keys_file"
    ok "Valid archive: artex-keys.tar.gz"
    found=$((found + 1))
  elif [[ -f "$keys_file" ]]; then
    log "Found artex-keys.tar.gz (pass --with-keys to restore)"
  fi
  if [[ "$with_data" == "1" ]]; then
    [[ -f "$data_file" ]] || { err "Requested --with-data but missing: $data_file"; exit 1; }
    verify_archive "$data_file"
    ok "Valid archive: artex-data.tar.gz"
    found=$((found + 1))
  elif [[ -f "$data_file" ]]; then
    log "Found artex-data.tar.gz (pass --with-data to restore)"
  fi
  if [[ "$with_mongo" == "1" ]]; then
    [[ -f "$mongo_file" ]] || { err "Requested --with-mongo but missing: $mongo_file"; exit 1; }
    verify_archive "$mongo_file"
    ok "Valid archive: scopesentry-mongo.archive.gz"
    found=$((found + 1))
  elif [[ -f "$mongo_file" ]]; then
    log "Found scopesentry-mongo.archive.gz (pass --with-mongo to restore)"
  fi

  [[ "$found" -gt 0 ]] || { err "No matching archives selected/found in $src"; exit 1; }

  if [[ "$confirm" != "1" ]]; then
    warn "Dry-run complete — no data was modified. Re-run with --yes to restore selected archive(s)."
    return 0
  fi

  need_cmd docker
  local pg_user pg_db pg_cid helper_img mongo_cid mongo_user mongo_pass
  pg_user="$(read_env_value "$ENV_FILE" "POSTGRES_USER")"; pg_user="${pg_user:-artex}"
  pg_db="$(read_env_value "$ENV_FILE" "POSTGRES_DB")";     pg_db="${pg_db:-artex}"
  pg_cid="$(docker ps -q -f name='^artex-postgres$' 2>/dev/null || true)"
  helper_img=""
  [[ -n "$pg_cid" ]] && helper_img="$(docker inspect --format '{{.Image}}' "$pg_cid" 2>/dev/null || echo '')"

  if [[ -f "$db_file" ]]; then
    [[ -n "$pg_cid" ]] || { err "artex-postgres must be running to restore artex-unified-db.sql.gz"; exit 1; }
    log "Restoring artex-postgres ($pg_db)..."
    gunzip -c "$db_file" | docker exec -i "$pg_cid" psql -v ON_ERROR_STOP=1 -U "$pg_user" -d "$pg_db"
    ok "Restored artex-postgres ($pg_db)"
  fi

  if [[ "$with_keys" == "1" ]]; then
    [[ -n "$helper_img" ]] || { err "artex-postgres must be running to resolve local helper image for --with-keys"; exit 1; }
    log "Restoring data/keys/ (UID 10001, mode 700)..."
    mkdir -p "$ROOT_DIR/data/keys"
    docker run --rm -i -v "$ROOT_DIR/data/keys:/target" "$helper_img" \
      sh -c 'tar -xzf - -C /target && chown -R 10001:10001 /target && chmod 700 /target' < "$keys_file"
    ok "Restored data/keys/"
  fi

  if [[ "$with_data" == "1" ]]; then
    [[ -n "$helper_img" ]] || { err "artex-postgres must be running to resolve local helper image for --with-data"; exit 1; }
    log "Restoring data/artex/ (UID 10001)..."
    mkdir -p "$ROOT_DIR/data/artex"
    docker run --rm -i -v "$ROOT_DIR/data/artex:/target" "$helper_img" \
      sh -c 'tar -xzf - -C /target && chown -R 10001:10001 /target' < "$data_file"
    ok "Restored data/artex/"
  fi

  if [[ "$with_mongo" == "1" ]]; then
    mongo_cid="$(docker ps -q -f name='^scopesentry-mongodb$' 2>/dev/null || true)"
    mongo_user="$(read_env_value "$ENV_FILE" "MONGO_INITDB_ROOT_USERNAME")"
    mongo_pass="$(read_env_value "$ENV_FILE" "MONGO_INITDB_ROOT_PASSWORD")"
    [[ -n "$mongo_cid" ]] || { err "scopesentry-mongodb must be running for --with-mongo"; exit 1; }
    [[ -n "$mongo_user" && -n "$mongo_pass" ]] || { err "ScopeSentry Mongo credentials missing in .env"; exit 1; }
    log "Restoring scopesentry-mongodb..."
    docker exec -i -e MONGO_RESTORE_PASS="$mongo_pass" -e MONGO_RESTORE_USER="$mongo_user" "$mongo_cid" sh -c '
      cfg="$(mktemp)"
      trap "rm -f \"$cfg\"" EXIT
      chmod 600 "$cfg"
      printf "password: %s\n" "$MONGO_RESTORE_PASS" > "$cfg"
      exec mongorestore --username "$MONGO_RESTORE_USER" --authenticationDatabase admin --config "$cfg" --drop --archive --gzip
    ' < "$mongo_file"
    ok "Restored scopesentry-mongodb"
  fi

  ok "Restore complete. Restart affected containers (e.g., docker compose restart artex)."
}

cmd_doctor() {
  log "ARTEX Unified Doctor"
  echo "  arch: $(uname -m)"

  local pg_user pg_db
  pg_user="artex"
  pg_db="artex"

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
    pg_user="$(read_env_value "$ENV_FILE" "POSTGRES_USER")"; pg_user="${pg_user:-artex}"
    pg_db="$(read_env_value "$ENV_FILE" "POSTGRES_DB")";     pg_db="${pg_db:-artex}"
    echo "  ARTEX_VERSION=${u_ver:-0.3.15-unified}"
    echo "  COMPOSE_PROFILES=${u_prof:-<core only>}"
  else
    warn "Root .env not found (copy .env.example to .env and chmod 600 .env)"
  fi

  if [[ -d "$ROOT_DIR/data/keys" ]]; then
    local k_perms
    k_perms="$(stat -c '%a' "$ROOT_DIR/data/keys" 2>/dev/null || stat -f '%Lp' "$ROOT_DIR/data/keys" 2>/dev/null || echo '?')"
    if [[ "$k_perms" == "700" ]]; then
      ok "data/keys permissions: 700"
    else
      warn "data/keys permissions: $k_perms (recommend chmod 700 data/keys)"
    fi
  else
    warn "data/keys directory not found"
  fi

  local skill_count
  skill_count="$(find "$ROOT_DIR/skills" -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l | tr -d ' ')"
  ok "Skills detected in ./skills/: $skill_count"

  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ok "Docker daemon reachable"
    (cd "$ROOT_DIR" && docker compose --profile browser --profile scopesentry --profile scan config --quiet) \
      && ok "Unified docker-compose.yml valid (browser/scopesentry/scan)" \
      || err "Unified docker-compose.yml invalid"

    if [[ -f "$ROOT_DIR/docker-compose.lab.yml" ]]; then
      (cd "$ROOT_DIR" && docker compose -f docker-compose.yml -f docker-compose.lab.yml --profile browser --profile scopesentry --profile scan --profile lab config --quiet) \
        && ok "Unified docker-compose.lab.yml overlay valid (lab)" \
        || err "Unified docker-compose.lab.yml overlay invalid"
    fi

    echo
    log "Container status:"
    (cd "$ROOT_DIR" && docker compose --profile browser --profile scopesentry ps) || true

    if docker ps -q -f name='^artex$' >/dev/null 2>&1 && [[ -n "$(docker ps -q -f name='^artex$')" ]]; then
      echo "  artex uid: $(docker exec artex id -u 2>/dev/null || echo '?')"
      if docker exec artex test -s /app/keys/jwt.key 2>/dev/null; then
        ok "Persistent /app/keys/jwt.key present"
      else
        warn "/app/keys/jwt.key missing or empty inside artex"
      fi
    fi

    if docker ps -q -f name='^artex-postgres$' >/dev/null 2>&1 && [[ -n "$(docker ps -q -f name='^artex-postgres$')" ]]; then
      echo
      log "MCP server configs (artex-postgres):"
      docker exec artex-postgres psql -U "$pg_user" -d "$pg_db" -c \
        "SELECT name, transport, enabled, url FROM mcp_servers ORDER BY id;" 2>/dev/null \
        || warn "Could not query mcp_servers table"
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
Usage: ./scripts/ops.sh <command> [options]

Commands:
  doctor                                Health, .env/keys perms, Compose (incl. lab), containers, UID, jwt.key, MCPs & validation check
  backup [--no-artex-data] [--keep N] [--encrypt]  Verified local backup (+ optional age/gpg encryption & SHA256SUMS)
  verify-backup <dir>                   Verify SHA256SUMS + ephemeral Postgres restore test (--network none)
  restore <dir> [--yes] [--with-keys] [--with-data] [--with-mongo]   Verify archives (dry-run by default); pass --yes to restore
EOF
}

case "${1:-}" in
  doctor)        cmd_doctor ;;
  backup)        shift; cmd_backup "$@" ;;
  verify-backup) shift; cmd_verify_backup "$@" ;;
  restore)       shift; cmd_restore "$@" ;;
  -h|--help|"")  usage ;;
  *) err "Unknown command: $1"; usage; exit 1 ;;
esac
