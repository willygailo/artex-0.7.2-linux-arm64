#!/usr/bin/env bash
# Safe upstream updater for ARTEX + Playwright MCP + ScopeSentry (Docker).
# Never modifies your .env secrets, ./keys/, ./data/, or custom overlays.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARTEX_DIR="$ROOT_DIR/artex-docker"
SS_DIR="$ROOT_DIR/scopesentry-docker"
BACKUP_ROOT="$ROOT_DIR/backups"

ARTEX_COMPOSE=(-f "$ARTEX_DIR/docker-compose.ghcr.yml" -f "$ARTEX_DIR/docker-compose.playwright.yml")
SS_COMPOSE=(-f "$SS_DIR/docker-compose.yml")

UPSTREAM_ARTEX_RAW="https://raw.githubusercontent.com/BaaRai/ARTEX/main"
UPSTREAM_ARTEX_API="https://api.github.com/repos/BaaRai/ARTEX/releases/latest"
UPSTREAM_SS_API="https://api.github.com/repos/Autumn-27/ScopeSentry/releases/latest"

log()  { printf '\033[1;34m[update]\033[0m %s\n' "$*"; }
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

cmd_backup() {
  need_cmd docker
  local ts dest pg_user pg_db
  ts="$(date +%Y%m%d-%H%M%S)"
  dest="$BACKUP_ROOT/$ts"
  mkdir -p "$dest"
  chmod 700 "$dest"

  pg_user="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_USER")"
  pg_user="${pg_user:-artex}"
  pg_db="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_DB")"
  pg_db="${pg_db:-artex}"

  log "Backing up ARTEX PostgreSQL database ($pg_db)..."
  docker compose --project-directory "$ARTEX_DIR" "${ARTEX_COMPOSE[@]}" \
    exec -T postgres pg_dump -U "$pg_user" -d "$pg_db" \
    | gzip -9 > "$dest/artex-db.sql.gz"
  chmod 600 "$dest/artex-db.sql.gz"

  if [[ -d "$ARTEX_DIR/keys" ]]; then
    local helper_img
    helper_img="$(docker inspect --format '{{.Image}}' artex-docker-postgres-1 2>/dev/null || echo '')"
    if [[ -n "$helper_img" ]]; then
      log "Backing up artex-docker/keys/ (read-only helper container)..."
      docker run --rm \
        -v "$ARTEX_DIR/keys:/from:ro" \
        "$helper_img" \
        tar -czf - -C /from . > "$dest/artex-keys.tar.gz"
      chmod 600 "$dest/artex-keys.tar.gz"
    else
      warn "Could not resolve local Postgres image to archive keys/; run with ARTEX running."
    fi
  else
    warn "No $ARTEX_DIR/keys directory found; skipping key archive."
  fi

  log "Backup complete: $dest"
  ls -lh "$dest"
  echo "  Note: ScopeSentry data persists in $SS_DIR/data/ (MongoDB/Redis/files)."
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

  docker compose --project-directory "$ARTEX_DIR" "${ARTEX_COMPOSE[@]}" ps
  docker exec artex-docker-postgres-1 psql -U "${PG_USER:-artex}" -d "${PG_DB:-artex}" -c \
    "SELECT name, transport, enabled, last_connect_ok, last_connect_err FROM mcp_servers ORDER BY id;" || true
}

cmd_artex() {
  need_cmd docker
  local requested_tag="${1:-}"
  cmd_backup

  if [[ -n "$requested_tag" ]]; then
    set_artex_tag "$requested_tag"
  fi

  log "Pulling ARTEX + runner + sandbox images (--profile build-only)..."
  docker compose --project-directory "$ARTEX_DIR" "${ARTEX_COMPOSE[@]}" --profile build-only pull

  log "Recreating ARTEX + Playwright MCP stack..."
  docker compose --project-directory "$ARTEX_DIR" "${ARTEX_COMPOSE[@]}" up -d

  PG_USER="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_USER")"; PG_USER="${PG_USER:-artex}"
  PG_DB="$(read_env_value "$ARTEX_DIR/.env" "POSTGRES_DB")"; PG_DB="${PG_DB:-artex}"
  verify_artex
}

cmd_scopesentry() {
  need_cmd docker
  [[ -f "$SS_DIR/docker-compose.yml" ]] || { err "Missing $SS_DIR/docker-compose.yml"; exit 1; }

  log "Pulling ScopeSentry images (keeps custom RAM limits & artex-net)..."
  docker compose --project-directory "$SS_DIR" "${SS_COMPOSE[@]}" pull

  log "Recreating ScopeSentry stack..."
  docker compose --project-directory "$SS_DIR" "${SS_COMPOSE[@]}" up -d

  local code="000"
  for _ in $(seq 1 15); do
    code="$(curl -sS -o /dev/null -w "%{http_code}" --max-time 5 http://127.0.0.1:8082/ || echo "000")"
    [[ "$code" == "200" ]] && break
    sleep 2
  done
  echo "  ScopeSentry UI: HTTP $code"
  docker compose --project-directory "$SS_DIR" "${SS_COMPOSE[@]}" ps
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
  log "Note: .env, docker-compose.playwright.yml, and scopesentry-docker/docker-compose.yml were NOT touched."
}

usage() {
  cat <<EOF
Usage: ./update.sh <command> [args]

Commands:
  check                 Read-only check of upstream releases & Compose diffs
  backup                Back up ARTEX Postgres DB + keys/ to ./backups/
  artex [tag]           Backup, optionally bump ARTEX_IMAGE_TAG, pull (--profile build-only), restart & verify
  scopesentry           Pull latest ScopeSentry image (keeps RAM limits), restart & verify
  sync-files [--yes]    Diff & update artex-docker/docker-compose.ghcr.yml and .env.example (saves .bak)
  all                   Run check, artex (includes backup), and scopesentry

Examples:
  ./update.sh check
  ./update.sh backup
  ./update.sh artex 0.7.3
  ./update.sh scopesentry
  ./update.sh sync-files
EOF
}

case "${1:-}" in
  check)       cmd_check ;;
  backup)      cmd_backup ;;
  artex)       cmd_artex "${2:-}" ;;
  scopesentry) cmd_scopesentry ;;
  sync-files)  cmd_sync_files "${2:-}" ;;
  all)         cmd_check; cmd_artex; cmd_scopesentry ;;
  -h|--help|"") usage ;;
  *)           err "Unknown command: $1"; usage; exit 1 ;;
esac
