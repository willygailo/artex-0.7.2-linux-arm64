#!/usr/bin/env bash
# Single-command fresh build, startup, MCP wiring & verification for ARTEX Unified.
#
# Usage: ./scripts/install.sh [options]
# - Runs pre-flight checks (Docker, Compose, Python, curl, disk, RAM, bind mounts)
# - Bootstraps .env safely if missing & auto-switches Dockerfile if .docker-staging/ is absent
# - Creates persistent ./data/ dirs with UID 10001 / chmod 700 data/keys (no host sudo)
# - Builds & starts all services for active COMPOSE_PROFILES (with optional retry)
# - Waits for healthchecks, idempotently upserts MCP rows (preserving X-API-Key)
# - Prints initial ScopeSentry login & runs doctor + swarm-smoke.sh
# - Never prints .env secrets and never deletes existing data or volumes.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"
MODE="auto"            # auto | staged | from-source
WITH_CVE_TOOLS=0
NO_CACHE=0
PULL_BASE=0
BUILD_RETRIES=1
SKIP_DOCTOR=0
SKIP_SMOKE=0
TIMEOUT_SEC=180
DRY_RUN=0

info() { printf '\033[1;34m[install]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: ./scripts/install.sh [options]

Options:
  --from-source          Force source-artex/Dockerfile.from-source
  --staged               Force source-artex/Dockerfile (requires .docker-staging/)
  --with-cve-tools       Enable INSTALL_CVE_TOOLS=1 (grype + pip-audit) before build
  --no-cache             Pass --no-cache to docker compose build (zero cached layers)
  --pull                 Pass --pull to docker compose build (latest patch base layers)
  --build-retries <N>    Retry docker compose build up to N times on transient error (default: 1)
  --timeout <sec>        Max seconds to wait per container healthcheck (default: 180)
  --skip-doctor          Skip ./scripts/ops.sh doctor
  --skip-smoke           Skip ./scripts/swarm-smoke.sh
  --env-file <path>      Override .env file path
  --dry-run              Run pre-flight checks and print planned commands without mutating anything
  -h, --help             Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-source)    MODE="from-source" ;;
    --staged)         MODE="staged" ;;
    --with-cve-tools) WITH_CVE_TOOLS=1 ;;
    --no-cache)       NO_CACHE=1 ;;
    --pull)           PULL_BASE=1 ;;
    --build-retries)
      [[ $# -ge 2 && "$2" =~ ^[0-9]+$ ]] || die "--build-retries requires a non-negative integer"
      BUILD_RETRIES="$2"; shift ;;
    --timeout)
      [[ $# -ge 2 && "$2" =~ ^[1-9][0-9]*$ ]] || die "--timeout requires a positive integer"
      TIMEOUT_SEC="$2"; shift ;;
    --skip-doctor)    SKIP_DOCTOR=1 ;;
    --skip-smoke)     SKIP_SMOKE=1 ;;
    --env-file)
      [[ $# -ge 2 ]] || die "--env-file requires a path"
      ENV_FILE="$2"; shift ;;
    --dry-run)        DRY_RUN=1 ;;
    -h|--help)        usage; exit 0 ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
  shift
done

read_env() {
  local key="$1"
  [[ -f "$ENV_FILE" ]] || return 0
  awk -F= -v k="$key" '
    $0 ~ /^[[:space:]]*#/ { next }
    {
      lhs = $1; gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)
      if (lhs == k) {
        sub(/^[^=]*=/, "")
        sub(/\r$/, "")
        print
        exit
      }
    }
  ' "$ENV_FILE"
}

staging_ready() {
  [[ -x "$ROOT_DIR/.docker-staging/artex" \
     && -d "$ROOT_DIR/.docker-staging/bin" \
     && -d "$ROOT_DIR/.docker-staging/opt" \
     && -n "$(ls -A "$ROOT_DIR/.docker-staging/bin" 2>/dev/null || true)" \
     && -n "$(ls -A "$ROOT_DIR/.docker-staging/opt" 2>/dev/null || true)" ]]
}

has_profile() {
  local target="$1"
  local normalized
  normalized=",$(echo "${COMPOSE_PROFILES:-}" | tr -d '[:space:]'),"
  [[ "$normalized" == *,"$target",* ]]
}

# Print a command cleanly (shell-quoted) for --dry-run transparency.
print_cmd() {
  printf '  [dry-run] '
  printf '%q ' "$@"
  printf '\n'
}

wait_healthy() {
  local container="$1"
  local elapsed=0
  local status=""
  info "Waiting for $container to become healthy (timeout ${TIMEOUT_SEC}s)..."
  while (( elapsed < TIMEOUT_SEC )); do
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container" 2>/dev/null || echo 'missing')"
    case "$status" in
      healthy|running)
        if [[ "$status" == "running" ]]; then
          local has_hc
          has_hc="$(docker inspect --format '{{if .State.Health}}yes{{else}}no{{end}}' "$container" 2>/dev/null || echo 'no')"
          if [[ "$has_hc" == "no" ]]; then
            ok "$container is running"
            return 0
          fi
        else
          ok "$container is healthy"
          return 0
        fi
        ;;
      exited|dead)
        warn "$container stopped unexpectedly (status=$status). Recent logs:"
        docker logs --tail=40 "$container" 2>&1 || true
        die "$container failed to start"
        ;;
      unhealthy)
        # Allow a brief moment only if still early; otherwise dump logs and fail.
        if (( elapsed >= 30 )); then
          warn "$container reported unhealthy. Recent logs:"
          docker logs --tail=40 "$container" 2>&1 || true
          die "$container is unhealthy"
        fi
        ;;
    esac
    sleep 2
    elapsed=$((elapsed + 2))
  done
  warn "Timed out waiting for $container (last status=$status). Recent logs:"
  docker logs --tail=40 "$container" 2>&1 || true
  die "Timed out waiting for $container"
}

cd "$ROOT_DIR"

# ---------------------------------------------------------------------------
# 1. Pre-flight checks
# ---------------------------------------------------------------------------
info "Step 1/7: Running pre-flight checks..."
for cmd in docker python3 curl; do
  command -v "$cmd" >/dev/null 2>&1 || die "Required command not found: $cmd (see W-Instalition.md Step 0)"
done
docker compose version >/dev/null 2>&1 || die "docker compose v2 plugin not available (see W-Instalition.md Step 0)"
[[ -f "$ROOT_DIR/docker-compose.yml" ]] || die "docker-compose.yml not found in $ROOT_DIR"
[[ -x "$ROOT_DIR/scripts/setup-env.sh" ]] || die "scripts/setup-env.sh missing or not executable"

if docker info >/dev/null 2>&1; then
  ok "Docker daemon reachable"
elif [[ "$DRY_RUN" == "1" ]]; then
  warn "Docker daemon not reachable (continuing because --dry-run is set)"
else
  die "Docker daemon not reachable. Start it with: sudo systemctl enable --now docker"
fi

# Verify required read-only bind-mount paths exist so Docker never creates empty dirs.
for req_path in "$ROOT_DIR/skills" "$ROOT_DIR/wordlists" "$ROOT_DIR/Memory-Research-Autumn/AI-memory.md"; do
  [[ -e "$req_path" ]] || die "Required bind-mount path missing: $req_path"
done
ok "Required bind-mount paths present (skills, wordlists, AI-memory.md)"

free_mb="$(df -Pm "$ROOT_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || echo '')"
if [[ "$free_mb" =~ ^[0-9]+$ ]]; then
  if (( free_mb < 15360 )); then
    warn "Low free disk space: ${free_mb} MB (recommend >= 15360 MB / 15 GB for fresh build)"
  else
    ok "Free disk space: $((free_mb / 1024)) GB"
  fi
fi

avail_mb="$(awk '/MemAvailable:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo '')"
if [[ "$avail_mb" =~ ^[0-9]+$ ]]; then
  if (( avail_mb < 2048 )); then
    warn "Low available RAM: ${avail_mb} MB (close heavy apps before Docker build)"
  else
    ok "Available RAM: ${avail_mb} MB"
  fi
fi

# ---------------------------------------------------------------------------
# 2. Verify / bootstrap .env & resolve Dockerfile mode
# ---------------------------------------------------------------------------
info "Step 2/7: Checking .env and Dockerfile build mode..."
env_exists=0
[[ -f "$ENV_FILE" ]] && env_exists=1

setup_args=(--env-file "$ENV_FILE")
[[ "$WITH_CVE_TOOLS" == "1" ]] && setup_args+=(--with-cve-tools)

if [[ "$MODE" == "staged" ]]; then
  staging_ready || die "--staged requested, but .docker-staging/{artex,bin,opt} is incomplete. Run ./scripts/stage-tools.sh --with-frontend or remove --staged."
  setup_args+=(--staged)
elif [[ "$MODE" == "from-source" ]]; then
  setup_args+=(--from-source)
fi

if [[ "$env_exists" == "0" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    warn ".env not found at $ENV_FILE (real run would auto-create it via scripts/setup-env.sh)"
    print_cmd "$ROOT_DIR/scripts/setup-env.sh" "${setup_args[@]}" --print-status
    RESOLVED_DF="source-artex/Dockerfile.from-source"
    if [[ "$MODE" == "staged" ]] || { [[ "$MODE" == "auto" ]] && staging_ready; }; then
      RESOLVED_DF="source-artex/Dockerfile"
    fi
    COMPOSE_PROFILES="browser,scopesentry"
    PG_USER="artex"
    PG_DB="artex"
    BIND_ADDR="127.0.0.1"
    INSTALL_CVE_TOOLS="$WITH_CVE_TOOLS"
  else
    info "Creating .env with safe defaults (you can add LLM/CVE keys later via --interactive or Web UI)..."
    "$ROOT_DIR/scripts/setup-env.sh" "${setup_args[@]}" --print-status
    env_exists=1
  fi
else
  cur_df="$(read_env ARTEX_DOCKERFILE)"
  cur_df="${cur_df:-source-artex/Dockerfile}"
  need_setup=0
  if [[ "$MODE" == "staged" || "$MODE" == "from-source" || "$WITH_CVE_TOOLS" == "1" ]]; then
    need_setup=1
  elif [[ "$cur_df" == "source-artex/Dockerfile" ]] && ! staging_ready; then
    warn ".env points to source-artex/Dockerfile, but .docker-staging/{artex,bin,opt} is missing/incomplete."
    warn "Switching automatically to source-artex/Dockerfile.from-source."
    setup_args+=(--from-source)
    need_setup=1
  fi

  if [[ "$need_setup" == "1" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      print_cmd "$ROOT_DIR/scripts/setup-env.sh" "${setup_args[@]}" --print-status
    else
      "$ROOT_DIR/scripts/setup-env.sh" "${setup_args[@]}" --print-status
    fi
  fi
fi

if [[ "$env_exists" == "1" ]]; then
  RESOLVED_DF="$(read_env ARTEX_DOCKERFILE)"
  RESOLVED_DF="${RESOLVED_DF:-source-artex/Dockerfile}"
  if [[ "$DRY_RUN" == "1" && "$MODE" == "from-source" ]]; then
    RESOLVED_DF="source-artex/Dockerfile.from-source"
  elif [[ "$DRY_RUN" == "1" && "$MODE" == "staged" ]]; then
    RESOLVED_DF="source-artex/Dockerfile"
  elif [[ "$DRY_RUN" == "1" && "$RESOLVED_DF" == "source-artex/Dockerfile" ]] && ! staging_ready; then
    RESOLVED_DF="source-artex/Dockerfile.from-source"
  fi
  COMPOSE_PROFILES="$(read_env COMPOSE_PROFILES)"
  PG_USER="$(read_env POSTGRES_USER)"; PG_USER="${PG_USER:-artex}"
  PG_DB="$(read_env POSTGRES_DB)";     PG_DB="${PG_DB:-artex}"
  BIND_ADDR="$(read_env ARTEX_BIND_ADDR)"; BIND_ADDR="${BIND_ADDR:-127.0.0.1}"
  INSTALL_CVE_TOOLS="$(read_env INSTALL_CVE_TOOLS)"; INSTALL_CVE_TOOLS="${INSTALL_CVE_TOOLS:-0}"
  [[ "$WITH_CVE_TOOLS" == "1" ]] && INSTALL_CVE_TOOLS="1"
fi

# Non-secret status recap
info "Resolved config: dockerfile=${RESOLVED_DF} | profiles=${COMPOSE_PROFILES:-<core only>} | cve_tools=${INSTALL_CVE_TOOLS} | pg_user=${PG_USER} | pg_db=${PG_DB} | bind=${BIND_ADDR}"
if [[ -z "${COMPOSE_PROFILES// /}" ]]; then
  warn "COMPOSE_PROFILES is empty — running core ARTEX + PostgreSQL only (browser & ScopeSentry sidecars skipped)."
fi

# Build --profile args array strictly from active COMPOSE_PROFILES
profile_args=()
IFS=',' read -r -a raw_profiles <<< "${COMPOSE_PROFILES:-}"
for p in "${raw_profiles[@]}"; do
  p_trim="$(echo "$p" | tr -d '[:space:]')"
  [[ -n "$p_trim" ]] && profile_args+=(--profile "$p_trim")
done

# ---------------------------------------------------------------------------
# 3. Prepare persistent ./data/ directories (UID 10001, chmod 700 keys)
# ---------------------------------------------------------------------------
info "Step 3/7: Preparing persistent ./data/ folders (UID 10001, no host sudo)..."
DATA_INIT_CMD='mkdir -p /data/artex/traffic /data/artex/sessions /data/artex/transcripts /data/keys /data/scopesentry/files /data/scopesentry/images /data/scopesentry/uploads /data/scopesentry/mongodb /data/scopesentry/redis && chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'
if [[ "$DRY_RUN" == "1" ]]; then
  print_cmd docker run --rm -v "$ROOT_DIR/data:/data" postgres:16-alpine sh -c "$DATA_INIT_CMD"
else
  docker run --rm -v "$ROOT_DIR/data:/data" postgres:16-alpine sh -c "$DATA_INIT_CMD"
  ok "Persistent ./data/ folders ready"
fi

# ---------------------------------------------------------------------------
# 4. Build & start Docker Compose stack (with transient-error retry)
# ---------------------------------------------------------------------------
info "Step 4/7: Building and starting ARTEX Docker stack..."
compose_base=(docker compose --env-file "$ENV_FILE" -f "$ROOT_DIR/docker-compose.yml")
if (( ${#profile_args[@]} > 0 )); then
  compose_base+=("${profile_args[@]}")
fi

build_args=()
[[ "$NO_CACHE" == "1" ]] && build_args+=(--no-cache)
[[ "$PULL_BASE" == "1" ]] && build_args+=(--pull)

build_cmd=("${compose_base[@]}" build)
if (( ${#build_args[@]} > 0 )); then
  build_cmd+=("${build_args[@]}")
fi
up_cmd=("${compose_base[@]}" up -d)

if [[ "$DRY_RUN" == "1" ]]; then
  print_cmd "${build_cmd[@]}"
  print_cmd "${up_cmd[@]}"
else
  max_attempts=$((1 + BUILD_RETRIES))
  attempt=1
  until "${build_cmd[@]}"; do
    if (( attempt >= max_attempts )); then
      die "Docker build failed after ${attempt} attempt(s). Re-run ./scripts/install.sh — finished layers are reused from Docker cache."
    fi
    warn "Build attempt ${attempt}/${max_attempts} failed (often a transient PyPI/network timeout). Retrying in 5s using cached layers..."
    attempt=$((attempt + 1))
    sleep 5
  done
  ok "Docker images built"
  "${up_cmd[@]}"
  ok "Containers started"
fi

# ---------------------------------------------------------------------------
# 5. Wait for all enabled services to report healthy
# ---------------------------------------------------------------------------
info "Step 5/7: Waiting for enabled containers to become healthy..."
expected_containers=(artex-postgres artex)
has_profile browser && expected_containers+=(artex-playwright-mcp)
has_profile scopesentry && expected_containers+=(scopesentry-mongodb scopesentry-redis scope-sentry)

if [[ "$DRY_RUN" == "1" ]]; then
  for c in "${expected_containers[@]}"; do
    echo "  [dry-run] wait_healthy $c (timeout ${TIMEOUT_SEC}s)"
  done
else
  for c in "${expected_containers[@]}"; do
    wait_healthy "$c"
  done
fi

# ---------------------------------------------------------------------------
# 6. Idempotent MCP wiring (preserves existing X-API-Key)
# ---------------------------------------------------------------------------
info "Step 6/7: Wiring internal MCP servers in PostgreSQL (${PG_USER}/${PG_DB})..."
mcp_sql=""
if has_profile browser; then
  mcp_sql+="INSERT INTO mcp_servers (name, transport, command, args, env, url, enabled)
VALUES ('browser', 'http', NULL, '[]'::jsonb, '{}'::jsonb, 'http://playwright-mcp:8931/mcp', true)
ON CONFLICT (name) DO UPDATE
  SET transport='http', command=NULL, args='[]'::jsonb, url='http://playwright-mcp:8931/mcp', enabled=true;
"
fi
if has_profile scopesentry; then
  mcp_sql+="INSERT INTO mcp_servers (name, transport, url, env, enabled)
VALUES ('ScopeSentry', 'http', 'http://scope-sentry:8082/mcp', '{\"X-API-Key\":\"\"}'::jsonb, true)
ON CONFLICT (name) DO UPDATE
  SET transport='http', url='http://scope-sentry:8082/mcp', enabled=true;
"
fi
mcp_sql+="SELECT id, name, transport, url, enabled FROM mcp_servers ORDER BY id;"

if [[ -n "$mcp_sql" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    print_cmd docker exec -i artex-postgres psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB"
    printf '%s\n' "$mcp_sql" | sed 's/^/    /'
  else
    printf '%s\n' "$mcp_sql" | docker exec -i artex-postgres psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB"
    ok "MCP server entries wired (existing X-API-Key preserved if already set)"
  fi
fi

# ---------------------------------------------------------------------------
# 7. Print initial ScopeSentry login & run doctor + swarm-smoke
# ---------------------------------------------------------------------------
info "Step 7/7: ScopeSentry credentials & health verification..."
if has_profile scopesentry; then
  if [[ "$DRY_RUN" == "1" ]]; then
    echo "  [dry-run] docker logs scope-sentry 2>&1 | grep -E 'User/Password:|Plugin Key:' | tail -n 10 || true"
  else
    echo "--- ScopeSentry Initial Credentials (change password on first login) ---"
    docker logs scope-sentry 2>&1 | grep -E "User/Password:|Plugin Key:" | tail -n 10 || echo "  (not printed in logs — if upgrading, use your existing ScopeSentry password)"
    echo "------------------------------------------------------------------------"
  fi
fi

if [[ "$SKIP_DOCTOR" == "0" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    print_cmd "$ROOT_DIR/scripts/ops.sh" doctor
  else
    "$ROOT_DIR/scripts/ops.sh" doctor
  fi
fi

if [[ "$SKIP_SMOKE" == "0" ]]; then
  if [[ "$DRY_RUN" == "1" ]]; then
    print_cmd "$ROOT_DIR/scripts/swarm-smoke.sh"
  else
    "$ROOT_DIR/scripts/swarm-smoke.sh"
  fi
fi

echo
ok "ARTEX installation flow complete!"
echo "  ARTEX Web UI    : http://${BIND_ADDR}:8787/"
if has_profile scopesentry; then
  echo "  ScopeSentry UI  : http://${BIND_ADDR}:8082/"
fi
echo "  MCP Config      : http://${BIND_ADDR}:8787/system/mcp"
echo "  CVE Intel       : http://${BIND_ADDR}:8787/function/cve-intel"
echo "  SBOM Analyzer   : http://${BIND_ADDR}:8787/function/sbom"
echo "  Dashboard       : http://${BIND_ADDR}:8787/dashboard"
echo "  Next: finish the 4 quick browser steps in W-Instalition.md."
