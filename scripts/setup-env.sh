#!/usr/bin/env bash
# Safe, idempotent, portable .env bootstrap & upgrade helper for ARTEX Unified.
#
# - Creates .env from .env.example if missing, generating CSPRNG hex passwords.
# - On an existing .env, preserves all secrets/LLM keys/custom overrides verbatim
#   and appends only missing keys from .env.example.
# - Auto-selects ARTEX_DOCKERFILE (source-artex/Dockerfile when .docker-staging/
#   is populated, or source-artex/Dockerfile.from-source on a fresh clone).
# - Never prints secret values; enforces chmod 600 on .env.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"
EXAMPLE_FILE="$ROOT_DIR/.env.example"
MODE="auto"          # auto | staged | from-source
WITH_CVE_TOOLS=0
PRINT_STATUS=0

usage() {
  cat <<'EOF'
Usage: ./scripts/setup-env.sh [options]

Options:
  --from-source          Set ARTEX_DOCKERFILE=source-artex/Dockerfile.from-source
  --staged               Set ARTEX_DOCKERFILE=source-artex/Dockerfile
  --with-cve-tools       Set INSTALL_CVE_TOOLS=1 (optional grype + pip-audit)
  --print-status         Print non-secret configuration summary after updating
  --env-file <path>      Override target .env path
  --example-file <path>  Override source .env.example path
  -h, --help             Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-source)    MODE="from-source" ;;
    --staged)         MODE="staged" ;;
    --with-cve-tools) WITH_CVE_TOOLS=1 ;;
    --print-status)   PRINT_STATUS=1 ;;
    --env-file)       ENV_FILE="$2"; shift ;;
    --example-file)   EXAMPLE_FILE="$2"; shift ;;
    -h|--help)        usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
  shift
done

if [[ ! -f "$EXAMPLE_FILE" ]]; then
  echo "ERROR: example file not found: $EXAMPLE_FILE" >&2
  exit 1
fi

command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 1; }

# Auto-detect whether local .docker-staging/ is complete for the fast staged build.
RESOLVED_DOCKERFILE="source-artex/Dockerfile.from-source"
if [[ "$MODE" == "staged" ]]; then
  RESOLVED_DOCKERFILE="source-artex/Dockerfile"
elif [[ "$MODE" == "auto" ]]; then
  if [[ -x "$ROOT_DIR/.docker-staging/artex" && -d "$ROOT_DIR/.docker-staging/bin" && -d "$ROOT_DIR/.docker-staging/opt" ]] \
     && [[ -n "$(ls -A "$ROOT_DIR/.docker-staging/bin" 2>/dev/null || true)" ]] \
     && [[ -n "$(ls -A "$ROOT_DIR/.docker-staging/opt" 2>/dev/null || true)" ]]; then
    RESOLVED_DOCKERFILE="source-artex/Dockerfile"
  fi
fi

python3 - "$ENV_FILE" "$EXAMPLE_FILE" "$MODE" "$RESOLVED_DOCKERFILE" "$WITH_CVE_TOOLS" "$PRINT_STATUS" <<'PY'
import os, pathlib, secrets, sys

env_path = pathlib.Path(sys.argv[1])
ex_path = pathlib.Path(sys.argv[2])
mode = sys.argv[3]
resolved_df = sys.argv[4]
with_cve = sys.argv[5] == "1"
print_status = sys.argv[6] == "1"

created = not env_path.exists()
existing_lines = env_path.read_text(encoding="utf-8").splitlines() if not created else []
example_lines = ex_path.read_text(encoding="utf-8").splitlines()

def parse_kv(lines):
    out = {}
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v
    return out

def rand_hex():
    return secrets.token_hex(24)

cur = parse_kv(existing_lines)
ex = parse_kv(example_lines)

# Build working lines: start from existing (or example on fresh create).
lines = list(existing_lines) if not created else list(example_lines)
changed = created
added_keys = []
replaced_placeholders = []

def set_key(lines_list, key, value):
    for i, line in enumerate(lines_list):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in line:
            continue
        k, _ = line.split("=", 1)
        if k.strip() == key:
            if lines_list[i] != f"{key}={value}":
                lines_list[i] = f"{key}={value}"
                return True
            return False
    lines_list.append(f"{key}={value}")
    return True

# 1. Append any keys from .env.example missing in existing .env.
if not created:
    missing = [k for k in ex if k not in cur]
    if missing:
        lines.append("")
        lines.append("# Added by scripts/setup-env.sh")
        for k in missing:
            lines.append(f"{k}={ex[k]}")
            added_keys.append(k)
        changed = True

cur = parse_kv(lines)

# 2. Replace any CHANGE_ME_* placeholder passwords with CSPRNG hex values.
for pw_key in ("POSTGRES_PASSWORD", "MONGO_INITDB_ROOT_PASSWORD", "REDIS_PASSWORD"):
    val = cur.get(pw_key, "").strip()
    if not val or val.startswith("CHANGE_ME_"):
        set_key(lines, pw_key, rand_hex())
        replaced_placeholders.append(pw_key)
        changed = True

# 3. On fresh creation, apply recommended full-stack defaults.
if created:
    for k, v in {
        "COMPOSE_PROFILES": "browser,scopesentry",
        "INSTALL_ORIGIN_IP_TOOLS": "1",
        "INCLUDE_BBOT": "1",
        "INSTALL_SKILL_TOOLS": "1",
        "INSTALL_DEVSECOPS_TOOLS": "1",
        "INSTALL_CLOUD_IAC_TOOLS": "1",
        "INSTALL_CVE_TOOLS": "1" if with_cve else "0",
        "ARTEX_DOCKERFILE": resolved_df,
    }.items():
        if set_key(lines, k, v):
            changed = True
else:
    # Explicit mode overrides or missing ARTEX_DOCKERFILE.
    if mode in ("from-source", "staged") or not cur.get("ARTEX_DOCKERFILE", "").strip():
        if set_key(lines, "ARTEX_DOCKERFILE", resolved_df):
            changed = True
    if with_cve:
        if set_key(lines, "INSTALL_CVE_TOOLS", "1"):
            changed = True

# 4. Always enforce recommended safety & CVE intelligence defaults if blank/missing.
cur = parse_kv(lines)
for k in ("ARTEX_UNTRUSTED_BOUNDARY", "ARTEX_REDACT_SECRETS", "ARTEX_CVE_INTEL_ONLINE"):
    if not cur.get(k, "").strip():
        if set_key(lines, k, "1"):
            changed = True

env_path.parent.mkdir(parents=True, exist_ok=True)
if changed:
    env_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
os.chmod(env_path, 0o600)

action = "Created" if created else ("Updated" if changed else "Unchanged")
print(f"[setup-env] {action}: {env_path} (chmod 600)")
if added_keys:
    print(f"[setup-env] Added missing keys: {', '.join(added_keys)}")
if replaced_placeholders:
    print(f"[setup-env] Generated strong random passwords for: {', '.join(replaced_placeholders)}")

if print_status:
    final = parse_kv(env_path.read_text(encoding="utf-8").splitlines())
    print("[setup-env] Non-secret configuration summary:")
    for k in (
        "COMPOSE_PROFILES",
        "ARTEX_DOCKERFILE",
        "ARTEX_VERSION",
        "ARTEX_BIND_ADDR",
        "INSTALL_ORIGIN_IP_TOOLS",
        "INCLUDE_BBOT",
        "INSTALL_SKILL_TOOLS",
        "INSTALL_DEVSECOPS_TOOLS",
        "INSTALL_CLOUD_IAC_TOOLS",
        "INSTALL_CVE_TOOLS",
        "ARTEX_UNTRUSTED_BOUNDARY",
        "ARTEX_REDACT_SECRETS",
        "ARTEX_CVE_INTEL_ONLINE",
        "ARTEX_CVE_CACHE_TTL_HOURS",
    ):
        print(f"  {k}={final.get(k, '')}")
    for sk in ("POSTGRES_PASSWORD", "MONGO_INITDB_ROOT_PASSWORD", "REDIS_PASSWORD", "NVD_API_KEY", "GITHUB_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        state = "[set]" if final.get(sk, "").strip() else "[empty]"
        print(f"  {sk}={state}")
PY
