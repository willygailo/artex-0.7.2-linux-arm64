#!/usr/bin/env bash
# End-to-end ARTEX Swarm & stack smoke test.
# Checks: all expected containers healthy, artex UID 10001 + jwt.key, UIs (:8787/:8082),
# internal MCP reachability, skills + hardening policies count, artex-toolcheck, all 17 Swarm specialists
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

profile_enabled() {
  local p="$1" profiles
  profiles="$(read_env COMPOSE_PROFILES)"
  case ",$profiles," in
    *,"$p",*) return 0 ;;
    *) return 1 ;;
  esac
}

container_running() {
  docker ps --format '{{.Names}}' | grep -qx "$1"
}

check_container_healthy() {
  local name="$1" required="$2" status
  if ! container_running "$name"; then
    if [[ "$required" == "1" ]]; then
      fail "$name container is not running"
    fi
    return 0
  fi
  status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}running{{end}}' "$name" 2>/dev/null || echo 'unknown')"
  if [[ "$status" == "healthy" || "$status" == "running" ]]; then
    pass "$name container $status"
  else
    fail "$name health status: $status"
  fi
}

echo "=== ARTEX Swarm Smoke Test ==="

# 1. Core + active profile containers running & healthy
check_container_healthy "artex-postgres" 1
check_container_healthy "artex" 1
if profile_enabled "browser" || container_running "artex-playwright-mcp"; then
  check_container_healthy "artex-playwright-mcp" 1
fi
if profile_enabled "scopesentry" || container_running "scope-sentry"; then
  check_container_healthy "scopesentry-mongodb" 1
  check_container_healthy "scopesentry-redis" 1
  check_container_healthy "scope-sentry" 1
fi

# 2. Non-root UID & persistent jwt.key check
artex_uid="$(docker exec artex id -u 2>/dev/null || echo '?')"
[[ "$artex_uid" == "10001" ]] && pass "artex runs as non-root uid=10001" || fail "expected artex uid=10001, got $artex_uid"
if docker exec artex test -s /app/keys/jwt.key 2>/dev/null; then
  pass "persistent /app/keys/jwt.key present"
else
  fail "/app/keys/jwt.key missing or empty inside artex"
fi

# 3. HTTP UI & readiness checks
if curl -fsS --max-time 5 http://127.0.0.1:8787/readyz >/dev/null 2>&1; then
  pass "ARTEX /readyz healthy on http://127.0.0.1:8787/readyz"
else
  fail "ARTEX /readyz unhealthy on http://127.0.0.1:8787/readyz"
fi
if curl -fsS --max-time 5 http://127.0.0.1:8787/ >/dev/null 2>&1; then
  pass "ARTEX UI reachable on http://127.0.0.1:8787/"
else
  fail "ARTEX UI unreachable on http://127.0.0.1:8787/"
fi
if container_running "scope-sentry"; then
  s_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8082/ || echo '000')"
  if [[ "$s_code" == "200" || "$s_code" == "302" ]]; then
    pass "ScopeSentry UI reachable on http://127.0.0.1:8082/ (HTTP $s_code)"
  else
    fail "ScopeSentry UI unreachable on http://127.0.0.1:8082/ (HTTP $s_code)"
  fi
fi

# 4. Internal MCP reachability from inside artex
if container_running "artex-playwright-mcp"; then
  pw_code="$(docker exec artex curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://playwright-mcp:8931/mcp || echo '000')"
  if [[ "$pw_code" != "000" ]]; then
    pass "playwright-mcp reachable from artex (HTTP $pw_code)"
  else
    fail "playwright-mcp unreachable from artex"
  fi
  if docker exec artex-playwright-mcp node -e 'const fs=require("fs"); const pw=require("/usr/local/lib/node_modules/@playwright/mcp/node_modules/playwright-core"); const exe=pw.chromium.executablePath(); if(!fs.existsSync(exe)){console.error(exe); process.exit(1);}' >/dev/null 2>&1; then
    pass "playwright-mcp bundled chromium executable verified"
  else
    fail "playwright-mcp bundled chromium executable missing (rebuild artex-playwright-mcp)"
  fi
fi
if container_running "scope-sentry"; then
  ss_code="$(docker exec artex curl -sS -o /dev/null -w '%{http_code}' --max-time 5 http://scope-sentry:8082/mcp || echo '000')"
  if [[ "$ss_code" == "401" || "$ss_code" == "200" || "$ss_code" == "400" || "$ss_code" == "405" ]]; then
    pass "scope-sentry MCP reachable from artex (HTTP $ss_code)"
  else
    fail "scope-sentry MCP unreachable from artex (HTTP $ss_code)"
  fi
fi

# 5. Skills & hardening policy packs check
skill_count="$(docker exec artex sh -c 'find /app/skills -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l' | tr -d ' ')"
if [[ "$skill_count" -ge 42 ]]; then
  pass "skills loaded in container: $skill_count"
else
  warn "expected >=42 skills in container, found $skill_count"
fi
policy_count="$(docker exec artex sh -c 'find /app/policies/hardening -maxdepth 1 -name "*.yaml" | wc -l' | tr -d ' ')"
if [[ "$policy_count" -ge 10 ]]; then
  pass "hardening policy packs loaded in container: $policy_count"
else
  warn "expected >=10 hardening policy packs in container, found $policy_count"
fi

# 6. Swarm specialist roles seeded in PostgreSQL
pg_user="$(read_env POSTGRES_USER)"; pg_user="${pg_user:-artex}"
pg_db="$(read_env POSTGRES_DB)";     pg_db="${pg_db:-artex}"
expected=(recon_worker service_worker nuclei_worker webapp_worker secrets_worker verifier_worker cms_worker sast_worker browser_worker cloud_worker osint_scope_worker auth_sso_worker iac_k8s_worker realtime_api_worker purple_team_worker cve_intel_worker remediation_worker)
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
[[ "$missing" -eq 0 ]] && pass "all 17 Swarm specialist agents present in PostgreSQL" || fail "$missing Swarm agent(s) missing"

# 7. Toolcheck summary (verifies Tier A core parity + optional packs)
echo "--- artex-toolcheck ---"
docker exec artex artex-toolcheck || warn "artex-toolcheck reported missing optional tools"
for core_bin in govulncheck gobuster arjun wafw00f dnsrecon strings; do
  if docker exec artex sh -c "command -v \"$core_bin\"" >/dev/null 2>&1; then
    pass "core parity tool present: $core_bin"
  else
    warn "core parity tool missing (rebuild/stage to populate): $core_bin"
  fi
done

# 8. Optional lab target reachability
if container_running "artex-lab-target"; then
  if docker exec artex curl -fsS --max-time 3 http://artex-lab-target/ >/dev/null 2>&1; then
    pass "artex can reach isolated artex-lab-target"
  else
    warn "artex-lab-target is running but unreachable from artex (start with -f docker-compose.yml -f docker-compose.lab.yml --profile lab up -d)"
  fi
fi

echo "=== Smoke Test Complete ==="
