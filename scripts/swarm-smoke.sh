#!/usr/bin/env bash
# End-to-end ARTEX Swarm & stack smoke test.
# Checks: containers, skills count, artex-toolcheck, all 15 Swarm specialists
# seeded in PostgreSQL (matching agents_key_check), and optional lab target reachability.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT/.env"
read_env() {
  local key="$1"
  [[ -f "$ENV_FILE" ]] || return 0
  awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE"
}

pass() { printf '\033[32m[PASS]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[WARN]\033[0m %s\n' "$*"; }
fail() { printf '\033[31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

echo "=== ARTEX Swarm Smoke Test ==="

# 1. Core container running + healthy
if docker ps --format '{{.Names}}' | grep -qx 'artex'; then
  status="$(docker inspect --format '{{.State.Health.Status}}' artex 2>/dev/null || echo 'unknown')"
  [[ "$status" == "healthy" ]] && pass "artex container healthy" || warn "artex health status: $status"
else
  fail "artex container is not running"
fi

# 2. HTTP UI check
if curl -fsS --max-time 5 http://127.0.0.1:8787/ >/dev/null 2>&1; then
  pass "ARTEX UI reachable on http://127.0.0.1:8787/"
else
  fail "ARTEX UI unreachable on http://127.0.0.1:8787/"
fi

# 3. Skills check
skill_count="$(docker exec artex sh -c 'find /app/skills -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l' | tr -d ' ')"
if [[ "$skill_count" -ge 36 ]]; then
  pass "skills loaded in container: $skill_count"
else
  warn "expected >=36 skills in container, found $skill_count"
fi

# 4. Swarm specialist roles seeded in PostgreSQL
pg_user="$(read_env POSTGRES_USER)"; pg_user="${pg_user:-artex}"
pg_db="$(read_env POSTGRES_DB)";     pg_db="${pg_db:-artex}"
if docker ps --format '{{.Names}}' | grep -qx 'artex-postgres'; then
  expected=(recon_worker service_worker nuclei_worker webapp_worker secrets_worker verifier_worker cms_worker sast_worker browser_worker cloud_worker osint_scope_worker auth_sso_worker iac_k8s_worker realtime_api_worker purple_team_worker)
  missing=0
  for key in "${expected[@]}"; do
    found="$(docker exec artex-postgres psql -U "$pg_user" -d "$pg_db" -tAc "SELECT count(*) FROM agents WHERE key='${key}'" | tr -d ' ')"
    if [[ "$found" == "1" ]]; then
      pass "agent seeded: $key"
    else
      warn "agent missing in DB: $key"
      missing=$((missing + 1))
    fi
  done
  [[ "$missing" -eq 0 ]] && pass "all 15 Swarm specialist agents present in PostgreSQL" || fail "$missing Swarm agent(s) missing"
fi

# 5. Toolcheck summary
echo "--- artex-toolcheck ---"
docker exec artex artex-toolcheck || warn "artex-toolcheck reported missing optional tools"

# 6. Optional lab target reachability
if docker ps --format '{{.Names}}' | grep -qx 'artex-lab-target'; then
  if docker exec artex curl -fsS --max-time 3 http://artex-lab-target/ >/dev/null 2>&1; then
    pass "artex can reach isolated artex-lab-target"
  else
    warn "artex-lab-target is running but unreachable from artex (start with -f docker-compose.yml -f docker-compose.lab.yml --profile lab up -d)"
  fi
fi

echo "=== Smoke Test Complete ==="
