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
WITH_REDTEAM_PACK=0
WITH_CICD_PACK=0
INTERACTIVE=0
PRINT_STATUS=0

usage() {
  cat <<'EOF'
Usage: ./scripts/setup-env.sh [options]

Options:
  --interactive          Guided prompt wizard for timezone, CVE tools & API keys
                         (hidden input; never echoes or logs secret values)
  --from-source          Set ARTEX_DOCKERFILE=source-artex/Dockerfile.from-source
  --staged               Set ARTEX_DOCKERFILE=source-artex/Dockerfile
  --with-cve-tools       Set INSTALL_CVE_TOOLS=1 (optional grype + pip-audit)
  --with-redteam-pack    Set INSTALL_REDTEAM_API_PACK=1 (kr, jwt_tool, sslyze, schemathesis, dirsearch)
  --with-cicd-pack       Set INSTALL_CICD_IAC_PACK=1 (actionlint, zizmor, hadolint, conftest, cosign, yq)
  --print-status         Print non-secret configuration summary after updating
  --env-file <path>      Override target .env path
  --example-file <path>  Override source .env.example path
  -h, --help             Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --interactive|-i) INTERACTIVE=1 ;;
    --from-source)    MODE="from-source" ;;
    --staged)         MODE="staged" ;;
    --with-cve-tools)    WITH_CVE_TOOLS=1 ;;
    --with-redteam-pack) WITH_REDTEAM_PACK=1 ;;
    --with-cicd-pack)    WITH_CICD_PACK=1 ;;
    --print-status)      PRINT_STATUS=1 ;;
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

PY_SCRIPT="$(mktemp)"
trap 'rm -f "$PY_SCRIPT"' EXIT
cat <<'PY' > "$PY_SCRIPT"
import getpass, os, pathlib, secrets, sys

env_path = pathlib.Path(sys.argv[1])
ex_path = pathlib.Path(sys.argv[2])
mode = sys.argv[3]
resolved_df = sys.argv[4]
with_cve = sys.argv[5] == "1"
print_status = sys.argv[6] == "1"
interactive = sys.argv[7] == "1"
with_redteam = sys.argv[8] == "1"
with_cicd = sys.argv[9] == "1"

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
        "INSTALL_WEB_RECON_TOOLS": "1",
        "INSTALL_ORIGIN_IP_TOOLS": "1",
        "INCLUDE_BBOT": "1",
        "INSTALL_SKILL_TOOLS": "1",
        "INSTALL_DEVSECOPS_TOOLS": "1",
        "INSTALL_CLOUD_IAC_TOOLS": "1",
        "INSTALL_CVE_TOOLS": "1" if with_cve else "0",
        "INSTALL_REDTEAM_API_PACK": "1" if with_redteam else "0",
        "INSTALL_CICD_IAC_PACK": "1" if with_cicd else "0",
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
    if with_redteam:
        if set_key(lines, "INSTALL_REDTEAM_API_PACK", "1"):
            changed = True
    if with_cicd:
        if set_key(lines, "INSTALL_CICD_IAC_PACK", "1"):
            changed = True

# 4. Optional guided wizard for API keys, timezone, and optional CVE tools.
if interactive:
    def prompt_text(label, default=""):
        suffix = f" [{default}]" if default else ""
        sys.stdout.write(f"{label}{suffix}: ")
        sys.stdout.flush()
        raw = sys.stdin.readline()
        if not sys.stdin.isatty():
            sys.stdout.write("\n")
        if raw == "":
            return default
        val = raw.strip()
        return val if val else default

    def prompt_secret(label, already_set=False):
        hint = " (Enter to keep current)" if already_set else " (hidden, Enter to skip)"
        prompt = f"{label}{hint}: "
        if sys.stdin.isatty():
            val = getpass.getpass(prompt).strip()
        else:
            sys.stdout.write(prompt)
            sys.stdout.flush()
            val = sys.stdin.readline().rstrip("\r\n").strip()
            sys.stdout.write("\n")
        return val if val else None

    cur = parse_kv(lines)
    print("\n=== ARTEX Guided .env Setup ===")
    print(f"Target file: {env_path}")
    print(f"Build mode : {cur.get('ARTEX_DOCKERFILE', resolved_df)}")
    print("Leave optional fields blank (press Enter) to skip or keep existing values.\n")

    tz_default = cur.get("TIMEZONE", "").strip() or "Asia/Manila"
    tz = prompt_text("Timezone", tz_default)
    if set_key(lines, "TIMEZONE", tz):
        changed = True

    cve_default = "y" if (with_cve or cur.get("INSTALL_CVE_TOOLS", "0").strip() == "1") else "n"
    cve_ans = prompt_text("Install optional CVE/SBOM tools (grype + pip-audit)? (y/n)", cve_default).lower()
    cve_val = "1" if cve_ans in ("y", "yes", "1", "true") else "0"
    if set_key(lines, "INSTALL_CVE_TOOLS", cve_val):
        changed = True

    print("\nLLM Provider (choose 1-4):")
    print("  1) Skip / keep current (configure later in Web UI: System -> LLM)")
    print("  2) Anthropic Claude (ANTHROPIC_API_KEY)")
    print("  3) OpenAI (OPENAI_API_KEY)")
    print("  4) Custom OpenAI-compatible (OpenRouter, DeepSeek, Groq, Ollama, etc.)")
    choice = prompt_text("Select option", "1")
    cur = parse_kv(lines)

    if choice == "2":
        if set_key(lines, "ARTEX_LLM_PROVIDER", "anthropic"):
            changed = True
        key = prompt_secret("ANTHROPIC_API_KEY", bool(cur.get("ANTHROPIC_API_KEY", "").strip()))
        if key is not None and set_key(lines, "ANTHROPIC_API_KEY", key):
            changed = True
        model = prompt_text("ARTEX_LLM_MODEL (blank = default claude-opus-4-8)", cur.get("ARTEX_LLM_MODEL", "").strip())
        if model and set_key(lines, "ARTEX_LLM_MODEL", model):
            changed = True
    elif choice == "3":
        if set_key(lines, "ARTEX_LLM_PROVIDER", "openai"):
            changed = True
        key = prompt_secret("OPENAI_API_KEY", bool(cur.get("OPENAI_API_KEY", "").strip()))
        if key is not None and set_key(lines, "OPENAI_API_KEY", key):
            changed = True
        model = prompt_text("ARTEX_LLM_MODEL (blank = default gpt-4o)", cur.get("ARTEX_LLM_MODEL", "").strip())
        if model and set_key(lines, "ARTEX_LLM_MODEL", model):
            changed = True
    elif choice == "4":
        if set_key(lines, "ARTEX_LLM_PROVIDER", "openai"):
            changed = True
        base_url = prompt_text("ARTEX_LLM_BASE_URL (e.g. https://openrouter.ai/api/v1)", cur.get("ARTEX_LLM_BASE_URL", "").strip())
        if base_url and set_key(lines, "ARTEX_LLM_BASE_URL", base_url):
            changed = True
        model = prompt_text("ARTEX_LLM_MODEL (e.g. openai/gpt-4o-mini)", cur.get("ARTEX_LLM_MODEL", "").strip())
        if model and set_key(lines, "ARTEX_LLM_MODEL", model):
            changed = True
        key = prompt_secret("OPENAI_API_KEY (or provider key)", bool(cur.get("OPENAI_API_KEY", "").strip()))
        if key is not None and set_key(lines, "OPENAI_API_KEY", key):
            changed = True

    print("\nOptional CVE Intelligence API keys (both work anonymously when blank):")
    print("  NVD_API_KEY  -> https://nvd.nist.gov/developers/request-an-api-key")
    print("  GITHUB_TOKEN -> https://github.com/settings/personal-access-tokens/new (no repo scopes needed)")
    print("                  or classic: https://github.com/settings/tokens/new")
    cur = parse_kv(lines)
    nvd_key = prompt_secret("NVD_API_KEY", bool(cur.get("NVD_API_KEY", "").strip()))
    if nvd_key is not None and set_key(lines, "NVD_API_KEY", nvd_key):
        changed = True
    gh_token = prompt_secret("GITHUB_TOKEN", bool(cur.get("GITHUB_TOKEN", "").strip()))
    if gh_token is not None and set_key(lines, "GITHUB_TOKEN", gh_token):
        changed = True
    print("")

# 5. Always enforce recommended safety & CVE intelligence defaults if blank/missing.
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
        "TIMEZONE",
        "ARTEX_LLM_PROVIDER",
        "ARTEX_LLM_MODEL",
        "ARTEX_LLM_BASE_URL",
        "INSTALL_WEB_RECON_TOOLS",
        "INSTALL_ORIGIN_IP_TOOLS",
        "INCLUDE_BBOT",
        "INSTALL_SKILL_TOOLS",
        "INSTALL_DEVSECOPS_TOOLS",
        "INSTALL_CLOUD_IAC_TOOLS",
        "INSTALL_CVE_TOOLS",
        "INSTALL_REDTEAM_API_PACK",
        "INSTALL_CICD_IAC_PACK",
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
python3 "$PY_SCRIPT" "$ENV_FILE" "$EXAMPLE_FILE" "$MODE" "$RESOLVED_DOCKERFILE" "$WITH_CVE_TOOLS" "$PRINT_STATUS" "$INTERACTIVE" "$WITH_REDTEAM_PACK" "$WITH_CICD_PACK"
