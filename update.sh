#!/usr/bin/env bash
# Safe upstream updater & health doctor for ARTEX + Playwright MCP + ScopeSentry (Docker).
# Never modifies your .env secrets, ./keys/, ./data/, or custom overlays
# (docker-compose.local.yml, docker-compose.playwright.yml, docker-compose.worker-tools.yml).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARTEX_DIR="$ROOT_DIR/artex-docker"
SS_DIR="$ROOT_DIR/scopesentry-docker"
BACKUP_ROOT="$ROOT_DIR/backups"

SS_COMPOSE=(-f "$SS_DIR/docker-compose.yml")

UPSTREAM_ARTEX_RAW="https://raw.githubusercontent.com/BaaRai/ARTEX/main"
UPSTREAM_ARTEX_API="https://api.github.com/repos/BaaRai/ARTEX/releases/latest"
UPSTREAM_SS_API="https://api.github.com/repos/Autumn-27/ScopeSentry/releases/latest"

log()  { printf '\033[1;34m[update]\033[0m %s\n' "$*"; }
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

build_artex_compose() {
  ARTEX_COMPOSE=(-f "$ARTEX_DIR/docker-compose.ghcr.yml" -f "$ARTEX_DIR/docker-compose.playwright.yml")
  if [[ -f "$ARTEX_DIR/docker-compose.local.yml" ]]; then
    ARTEX_COMPOSE+=(-f "$ARTEX_DIR/docker-compose.local.yml")
  fi
  local use_custom="${ARTEX_USE_CUSTOM_WORKER:-$(read_env_value "$ARTEX_DIR/.env" "ARTEX_USE_CUSTOM_WORKER")}"
  if [[ "$use_custom" == "1" || "$use_custom" == "true" ]]; then
    if [[ -f "$ARTEX_DIR/docker-compose.worker-tools.yml" ]]; then
      ARTEX_COMPOSE+=(-f "$ARTEX_DIR/docker-compose.worker-tools.yml")
    else
      warn "ARTEX_USE_CUSTOM_WORKER is enabled but docker-compose.worker-tools.yml was not found."
    fi
  fi
}

artex_dc() {
  build_artex_compose
  docker compose --project-directory "$ARTEX_DIR" "${ARTEX_COMPOSE[@]}" "$@"
}

ss_dc() {
  docker compose --project-directory "$SS_DIR" "${SS_COMPOSE[@]}" "$@"
}

fetch_release_tag() {
  local url="$1"
  curl -fsSL --max-time 15 "$url" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tag_name","unknown"))'
}

cmd_check() {
  need_cmd curl
  need_cmd python3
  need_cmd diff

  local local_artex_tag remote_artex_tag remote_ss_tag running_ss_ver
  local_artex_tag="$(read_env_value "$ARTEX_DIR/.env" "ARTEX_IMAGE_TAG")"
  local_artex_tag="${local_artex_tag:-0.7.2}"

  log "Checking upstream GitHub releases..."
  remote_artex_tag="$(fetch_release_tag "$UPSTREAM_ARTEX_API" || echo "unreachable")"
  remote_ss_tag="$(fetch_release_tag "$UPSTREAM_SS_API" || echo "unreachable")"
  running_ss_ver="$(docker logs scope-sentry 2>&1 | awk '/^version: /{v=$2} END{print v}' || true)"

  echo
  printf "  %-14s local: %-12s upstream latest: %s\n" "ARTEX" "$local_artex_tag" "$remote_artex_tag"
  printf "  %-14s local: %-12s upstream latest: %s\n" "ScopeSentry" "${running_ss_ver:-unknown}" "$remote_ss_tag"
  echo

  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN

  for f in docker-compose.ghcr.yml .env.example; do
    log "Diffing $f against BaaRai/ARTEX/main..."
    if curl -fsSL --max-time 20 "$UPSTREAM_ARTEX_RAW/$f" -o "$tmpdir/$f"; then
      if diff -u "$ARTEX_DIR/$f" "$tmpdir/$f"; then
        echo "  (up to date)"
      fi
    else
      warn "Could not download $UPSTREAM_ARTEX_RAW/$f"
    fi
    echo
  done
}

verify_archive() {
  local file="$1"
  case "$file" in
    *.tar.gz|*.tgz)
      tar -tzf "$file" >/dev/null
      ;;
    *.gz)
      gzip -t "$file"
      ;;
  esac
}

cmd_backup() {
  need_cmd docker
  local ts dest pg_user pg_db pg_cid mongo_cid mongo_user mongo_pass
  ts="$(date +%Y%m%d-%H%M%S)"
  dest="$BACKUP_ROOT/$ts"
  mkdir -p "$dest"
  chmod 700 "$dest"

  pg_user="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_USER")"
  pg_user="${pg_user:-artex}"
  pg_db="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_DB")"
  pg_db="${pg_db:-artex}"

  pg_cid="$(docker ps -q -f name='^artex-postgres$' 2>/dev/null || true)"
  if [[ -n "$pg_cid" ]]; then
    pg_user="$(read_env_value "$ROOT_DIR/.env" "POSTGRES_USER")"
    pg_user="${pg_user:-artex}"
    pg_db="$(read_env_value "$ROOT_DIR/.env" "POSTGRES_DB")"
    pg_db="${pg_db:-artex}"
    log "Backing up unified ARTEX PostgreSQL database ($pg_db)..."
    docker exec "$pg_cid" pg_dump -U "$pg_user" -d "$pg_db" \
      | gzip -9 > "$dest/artex-unified-db.sql.gz"
    chmod 600 "$dest/artex-unified-db.sql.gz"
    verify_archive "$dest/artex-unified-db.sql.gz"
    ok "Verified artex-unified-db.sql.gz"
  else
    pg_cid="$(artex_dc ps -q postgres 2>/dev/null || true)"
    if [[ -n "$pg_cid" ]]; then
      log "Backing up legacy ARTEX PostgreSQL database ($pg_db)..."
      artex_dc exec -T postgres pg_dump -U "$pg_user" -d "$pg_db" \
        | gzip -9 > "$dest/artex-db.sql.gz"
      chmod 600 "$dest/artex-db.sql.gz"
      verify_archive "$dest/artex-db.sql.gz"
      ok "Verified artex-db.sql.gz"
    else
      warn "ARTEX Postgres container is not running; skipping DB dump."
    fi
  fi

  local keys_dir="$ARTEX_DIR/keys"
  if [[ -d "$ROOT_DIR/data/keys" ]]; then
    keys_dir="$ROOT_DIR/data/keys"
  fi
  if [[ -d "$keys_dir" ]]; then
    local helper_img=""
    if [[ -n "$pg_cid" ]]; then
      helper_img="$(docker inspect --format '{{.Image}}' "$pg_cid" 2>/dev/null || echo '')"
    fi
    if [[ -n "$helper_img" ]]; then
      log "Backing up ${keys_dir#$ROOT_DIR/}/ (read-only helper container)..."
      docker run --rm \
        -v "$keys_dir:/from:ro" \
        "$helper_img" \
        tar -czf - -C /from . > "$dest/artex-keys.tar.gz"
      chmod 600 "$dest/artex-keys.tar.gz"
      verify_archive "$dest/artex-keys.tar.gz"
      ok "Verified artex-keys.tar.gz"
    else
      warn "Could not resolve local Postgres image to archive keys/; run with ARTEX running."
    fi
  else
    warn "No keys directory found; skipping key archive."
  fi

  mongo_cid="$(ss_dc ps -q mongodb 2>/dev/null || true)"
  if [[ -n "$mongo_cid" ]]; then
    mongo_user="$(read_env_value "$SS_DIR/.env" "MONGO_INITDB_ROOT_USERNAME")"
    mongo_pass="$(read_env_value "$SS_DIR/.env" "MONGO_INITDB_ROOT_PASSWORD")"
    if [[ -n "$mongo_user" && -n "$mongo_pass" ]]; then
      log "Backing up ScopeSentry MongoDB..."
      ss_dc exec -T mongodb mongodump \
        --username "$mongo_user" \
        --password "$mongo_pass" \
        --authenticationDatabase admin \
        --archive --gzip > "$dest/scopesentry-mongo.archive.gz"
      chmod 600 "$dest/scopesentry-mongo.archive.gz"
      verify_archive "$dest/scopesentry-mongo.archive.gz"
      ok "Verified scopesentry-mongo.archive.gz"
    else
      warn "ScopeSentry MongoDB credentials not set in scopesentry-docker/.env; skipping mongodump."
    fi
  else
    log "ScopeSentry MongoDB not running; skipping mongodump."
  fi

  log "Backup complete: $dest"
  ls -lh "$dest"
  echo "  Note: ScopeSentry uploaded files/images persist in $SS_DIR/data/."
}

set_artex_tag() {
  local new_tag="$1" env_file="$ARTEX_DIR/.env"
  [[ -f "$env_file" ]] || { err "Missing $env_file"; exit 1; }
  log "Verifying ghcr.io/baarai/artex:$new_tag exists..."
  docker manifest inspect "ghcr.io/baarai/artex:$new_tag" >/dev/null
  python3 - "$env_file" "$new_tag" <<'PY'
import sys, pathlib
path = pathlib.Path(sys.argv[1])
tag = sys.argv[2]
lines = path.read_text().splitlines()
found = False
out = []
for line in lines:
    if line.startswith("ARTEX_IMAGE_TAG="):
        out.append(f"ARTEX_IMAGE_TAG={tag}")
        found = True
    else:
        out.append(line)
if not found:
    out.append(f"ARTEX_IMAGE_TAG={tag}")
path.write_text("\n".join(out) + "\n")
PY
  chmod 600 "$env_file"
  log "Updated ARTEX_IMAGE_TAG=$new_tag in $env_file"
}

verify_artex() {
  log "Checking ARTEX Web UI..."
  local code="000"
  for _ in $(seq 1 15); do
    code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 http://127.0.0.1:8787/ || echo "000")"
    [[ "$code" == "200" ]] && break
    sleep 2
  done
  echo "  ARTEX UI: HTTP $code"
  [[ "$code" == "200" ]] || warn "ARTEX UI did not return HTTP 200 yet; check logs."

  artex_dc ps
  local pg_cid
  pg_cid="$(artex_dc ps -q postgres 2>/dev/null || true)"
  if [[ -n "$pg_cid" ]]; then
    artex_dc exec -T postgres psql -U "${PG_USER:-artex}" -d "${PG_DB:-artex}" -c \
      "SELECT name, transport, enabled, last_connect_ok, last_connect_err FROM mcp_servers ORDER BY id;" || true
  fi
}

cmd_artex() {
  need_cmd docker
  local requested_tag="${1:-}"
  cmd_backup

  if [[ -n "$requested_tag" ]]; then
    set_artex_tag "$requested_tag"
  fi

  build_artex_compose
  log "Active Compose files: ${ARTEX_COMPOSE[*]}"

  log "Pulling ARTEX + runner + sandbox images (--profile build-only)..."
  artex_dc --profile build-only pull

  log "Recreating ARTEX + Playwright MCP + local overlay stack..."
  artex_dc up -d

  PG_USER="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_USER")"; PG_USER="${PG_USER:-artex}"
  PG_DB="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_DB")"; PG_DB="${PG_DB:-artex}"
  verify_artex
}

cmd_scopesentry() {
  need_cmd docker
  [[ -f "$SS_DIR/docker-compose.yml" ]] || { err "Missing $SS_DIR/docker-compose.yml"; exit 1; }

  log "Pulling ScopeSentry images (keeps custom RAM limits, logging & artex-net)..."
  ss_dc pull

  log "Recreating ScopeSentry stack..."
  ss_dc up -d

  local code="000"
  for _ in $(seq 1 15); do
    code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 http://127.0.0.1:8082/ || echo "000")"
    [[ "$code" == "200" ]] && break
    sleep 2
  done
  echo "  ScopeSentry UI: HTTP $code"
  ss_dc ps
}

cmd_sync_files() {
  need_cmd curl
  need_cmd diff
  local auto_yes=0
  [[ "${1:-}" == "--yes" ]] && auto_yes=1

  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN

  for f in docker-compose.ghcr.yml .env.example; do
    log "Fetching upstream $f..."
    curl -fsSL --max-time 20 "$UPSTREAM_ARTEX_RAW/$f" -o "$tmpdir/$f"
    if diff -u "$ARTEX_DIR/$f" "$tmpdir/$f"; then
      log "$f is already up to date."
      continue
    fi
    if [[ "$auto_yes" -eq 0 ]]; then
      read -r -p "Apply this update to artex-docker/$f? (saves .bak) [y/N] " ans
      [[ "$ans" =~ ^[Yy]$ ]] || { log "Skipped $f"; continue; }
    fi
    cp -p "$ARTEX_DIR/$f" "$ARTEX_DIR/$f.bak"
    cp "$tmpdir/$f" "$ARTEX_DIR/$f"
    log "Updated artex-docker/$f (backup saved as artex-docker/$f.bak)"
  done
  ok "Preserved custom overlays untouched: docker-compose.local.yml, docker-compose.playwright.yml, docker-compose.worker-tools.yml, .env"
}

check_env_file() {
  local file="$1"; shift
  if [[ ! -f "$file" ]]; then
    warn "Missing env file: $file"
    return 1
  fi
  local perms
  perms="$(stat -c '%a' "$file" 2>/dev/null || stat -f '%Lp' "$file" 2>/dev/null || echo '?')"
  if [[ "$perms" == "600" || "$perms" == "400" ]]; then
    ok "$file permissions: $perms"
  else
    warn "$file permissions are $perms (recommend: chmod 600 $file)"
  fi
  local k val
  for k in "$@"; do
    val="$(read_env_value "$file" "$k")"
    if [[ -n "$val" && "$val" != "change-me-please" ]]; then
      ok "  $k is set (masked)"
    else
      warn "  $k is empty or still default placeholder"
    fi
  done
}

cmd_doctor() {
  log "Running ARTEX Docker stack doctor..."
  echo "  Host arch: $(uname -m)"
  if [[ -f "$ROOT_DIR/artex" ]]; then
    local bin_info
    bin_info="$(file -b "$ROOT_DIR/artex" 2>/dev/null || echo 'unknown')"
    echo "  Bundled ./artex binary: $bin_info"
    if [[ "$(uname -m)" == "x86_64" && "$bin_info" == *"aarch64"* ]]; then
      warn "Bundled ./artex binary is ARM64 while host is x86_64; use Docker images (multi-arch) instead."
    fi
  fi

  local skill_count
  skill_count="$(find "$ROOT_DIR/skills" -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l | tr -d ' ')"
  ok "Skills detected in ./skills/: $skill_count"

  echo
  log "Checking environment files (values never printed)..."
  if [[ -f "$ROOT_DIR/.env" ]]; then
    check_env_file "$ROOT_DIR/.env" POSTGRES_PASSWORD || true
    local u_ver u_prof
    u_ver="$(read_env_value "$ROOT_DIR/.env" "ARTEX_VERSION")"
    u_prof="$(read_env_value "$ROOT_DIR/.env" "COMPOSE_PROFILES")"
    echo "  [unified] ARTEX_VERSION=${u_ver:-0.3.15-unified}"
    echo "  [unified] COMPOSE_PROFILES=${u_prof:-<core only>}"
  fi
  check_env_file "$ARTEX_DIR/.env" POSTGRES_PASSWORD ARTEX_RUNNER_TOKEN || true
  local tag shell_flag custom_worker
  tag="$(read_env_value "$ARTEX_DIR/.env" "ARTEX_IMAGE_TAG")"
  shell_flag="$(read_env_value "$ARTEX_DIR/.env" "ARTEX_SANDBOX_INTERACTIVE_SHELL")"
  custom_worker="$(read_env_value "$ARTEX_DIR/.env" "ARTEX_USE_CUSTOM_WORKER")"
  echo "  ARTEX_IMAGE_TAG=${tag:-<default>}"
  echo "  ARTEX_SANDBOX_INTERACTIVE_SHELL=${shell_flag:-off}"
  echo "  ARTEX_USE_CUSTOM_WORKER=${custom_worker:-0}"
  check_env_file "$SS_DIR/.env" MONGO_INITDB_ROOT_USERNAME MONGO_INITDB_ROOT_PASSWORD REDIS_PASSWORD || true

  echo
  log "Checking Docker daemon & Compose configs..."
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ok "Docker daemon reachable"
    build_artex_compose
    if artex_dc config --quiet; then
      ok "ARTEX layered Compose config valid (${ARTEX_COMPOSE[*]})"
    else
      err "ARTEX layered Compose config failed"
    fi
    if ss_dc config --quiet; then
      ok "ScopeSentry Compose config valid"
    else
      err "ScopeSentry Compose config failed"
    fi

    echo
    log "Checking running containers & UI endpoints..."
    artex_dc ps || true
    ss_dc ps || true
    if command -v curl >/dev/null 2>&1; then
      local a_code s_code
      a_code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1:8787/ 2>/dev/null || echo "down")"
      s_code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1:8082/ 2>/dev/null || echo "down")"
      echo "  ARTEX UI (:8787):       $a_code"
      echo "  ScopeSentry UI (:8082): $s_code"
    fi
  else
    warn "Docker daemon not reachable in this shell; skipped live Compose & container checks."
  fi

  if [[ -x "$ROOT_DIR/scripts/validate.sh" ]]; then
    echo
    log "Running scripts/validate.sh..."
    "$ROOT_DIR/scripts/validate.sh"
  fi
}

usage() {
  cat <<EOF
Usage: ./update.sh <command> [args]

Commands:
  check                 Read-only check of upstream releases & Compose diffs
  doctor                Health, security perms, Compose layering & skills preflight check
  backup                Back up ARTEX Postgres DB + keys/ + ScopeSentry MongoDB (verified)
  artex [tag]           Backup, optionally bump ARTEX_IMAGE_TAG, pull (--profile build-only), restart & verify
  scopesentry           Pull latest ScopeSentry image (keeps RAM limits & log rotation), restart & verify
  sync-files [--yes]    Diff & update upstream docker-compose.ghcr.yml and .env.example (keeps local overlays safe)
  all                   Run check, artex (includes backup), and scopesentry

Env toggles (in artex-docker/.env or shell):
  ARTEX_USE_CUSTOM_WORKER=1   Include docker-compose.worker-tools.yml overlay automatically

Examples:
  ./update.sh doctor
  ./update.sh check
  ./update.sh backup
  ./update.sh artex 0.7.3
  ./update.sh scopesentry
  ./update.sh sync-files
EOF
}

case "${1:-}" in
  check)       cmd_check ;;
  doctor)      cmd_doctor ;;
  backup)      cmd_backup ;;
  artex)       cmd_artex "${2:-}" ;;
  scopesentry) cmd_scopesentry ;;
  sync-files)  cmd_sync_files "${2:-}" ;;
  all)         cmd_check; cmd_artex; cmd_scopesentry ;;
  -h|--help|"") usage ;;
  *)           err "Unknown command: $1"; usage; exit 1 ;;
esac
