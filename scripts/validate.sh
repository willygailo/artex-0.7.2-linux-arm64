#!/usr/bin/env bash
# Automated validation suite for the ARTEX Docker distribution repository.
# Checks: skills YAML frontmatter, relative Markdown links, shell syntax,
# secret/data hygiene, and layered Docker Compose configs (when docker is available).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

errors=0

pass() { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; errors=$((errors + 1)); }

echo "=== 1. Shell script syntax (bash -n / sh -n) ==="
for s in scripts/ops.sh scripts/setup-env.sh scripts/install.sh scripts/swarm-smoke.sh wordlists/fetch-seclists.sh scripts/validate.sh scripts/stage-tools.sh scripts/fix-permissions.sh scripts/backup.sh scripts/load-apparmor.sh scripts/docker-install-packs.sh; do
  if bash -n "$s"; then
    pass "bash -n $s"
  else
    fail "bash -n $s"
  fi
done
if sh -n source-artex/start.sh; then
  pass "sh -n source-artex/start.sh"
else
  fail "sh -n source-artex/start.sh"
fi

echo
echo "=== 2. Skills YAML frontmatter ==="
if python3 - "$ROOT_DIR" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
skills_dir = root / "skills"
skill_files = sorted(skills_dir.glob("*/SKILL.md"))
if not skill_files:
    print("No skills found under skills/*/SKILL.md", file=sys.stderr)
    sys.exit(1)

bad = 0
for sf in skill_files:
    folder = sf.parent.name
    text = sf.read_text(encoding="utf-8")
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        print(f"MISSING FRONTMATTER: {sf.relative_to(root)}", file=sys.stderr)
        bad += 1
        continue
    fm = m.group(1)
    name_m = re.search(r"^name:\s*['\"]?([^'\"\n]+)['\"]?\s*$", fm, re.M)
    desc_m = re.search(r"^description:\s*(.+)$", fm, re.M)
    if not name_m:
        print(f"MISSING name: {sf.relative_to(root)}", file=sys.stderr)
        bad += 1
    elif name_m.group(1).strip() != folder:
        print(f"NAME MISMATCH ({name_m.group(1).strip()!r} != {folder!r}): {sf.relative_to(root)}", file=sys.stderr)
        bad += 1
    if not desc_m or not desc_m.group(1).strip().strip("'\""):
        print(f"MISSING description: {sf.relative_to(root)}", file=sys.stderr)
        bad += 1

if bad:
    sys.exit(1)
print(f"Validated {len(skill_files)} skills")
PY
then
  pass "All skills/*/SKILL.md frontmatter valid"
else
  fail "One or more skills/*/SKILL.md frontmatter checks failed"
fi

echo
echo "=== 2b. Hardening Policy Packs (policies/hardening/*.yaml) ==="
if python3 - "$ROOT_DIR" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
pdir = root / "policies" / "hardening"
files = sorted(pdir.glob("*.yaml"))
if len(files) < 10:
    print(f"Expected >=10 hardening policy packs, found {len(files)}", file=sys.stderr)
    sys.exit(1)

bad = 0
try:
    import yaml as _yaml  # type: ignore
except ImportError:
    _yaml = None
for pf in files:
    text = pf.read_text(encoding="utf-8")
    if _yaml is not None:
        try:
            data = _yaml.safe_load(text)
        except Exception as exc:
            print(f"YAML PARSE ERROR in {pf.relative_to(root)}: {exc}", file=sys.stderr)
            bad += 1
            continue
        if not isinstance(data, dict):
            print(f"INVALID YAML OBJECT in {pf.relative_to(root)}", file=sys.stderr)
            bad += 1
            continue
        for field in ("domain", "slug", "version", "controls"):
            if not data.get(field):
                print(f"MISSING {field} in {pf.relative_to(root)}", file=sys.stderr)
                bad += 1
    else:
        for field in ("domain:", "slug:", "version:", "controls:"):
            if not re.search(rf"^{field}\s*", text, re.M):
                print(f"MISSING {field} in {pf.relative_to(root)}", file=sys.stderr)
                bad += 1
        if not re.search(r"^\s*-\s*id:\s*\S+", text, re.M):
            print(f"NO CONTROLS defined in {pf.relative_to(root)}", file=sys.stderr)
            bad += 1

if bad:
    sys.exit(1)
print(f"Validated {len(files)} hardening policy packs")
PY
then
  pass "All policies/hardening/*.yaml packs valid"
else
  fail "One or more hardening policy packs invalid"
fi

echo
echo "=== 2c. Supply-chain pin matrix & static guards ==="
if python3 - "$ROOT_DIR" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
pins_path = root / "deploy" / "tool-pins.env"
if not pins_path.exists():
    print("MISSING deploy/tool-pins.env", file=sys.stderr)
    sys.exit(1)

bad = 0
sha_count = 0
for lineno, raw in enumerate(pins_path.read_text(encoding="utf-8").splitlines(), 1):
    line = raw.split("#", 1)[0].strip()
    if not line or "=" not in line:
        continue
    k, v = line.split("=", 1)
    k, v = k.strip(), v.strip()
    if "SHA256" in k:
        sha_count += 1
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            print(f"INVALID SHA256 at deploy/tool-pins.env:{lineno}: {k}={v!r}", file=sys.stderr)
            bad += 1
    elif k.endswith("_COMMIT"):
        if not re.fullmatch(r"[0-9a-f]{40}", v):
            print(f"INVALID COMMIT SHA at deploy/tool-pins.env:{lineno}: {k}={v!r}", file=sys.stderr)
            bad += 1
if sha_count < 30:
    print(f"Expected >=30 SHA256 pins in deploy/tool-pins.env, found {sha_count}", file=sys.stderr)
    bad += 1

df_src = (root / "source-artex" / "Dockerfile.from-source").read_text(encoding="utf-8")
if re.search(r"@latest\b", df_src):
    print("UNPINNED @latest found in source-artex/Dockerfile.from-source", file=sys.stderr)
    bad += 1

for wf in sorted((root / ".github" / "workflows").glob("*.yml")):
    text = wf.read_text(encoding="utf-8")
    if re.search(r"curl\b[^\n]*\|\s*(sh|bash)\b", text):
        print(f"MUTABLE curl|sh found in {wf.relative_to(root)}", file=sys.stderr)
        bad += 1

gi = (root / ".gitignore").read_text(encoding="utf-8")
di = (root / ".dockerignore").read_text(encoding="utf-8")
if "nukerat-1.11.1" not in gi or "nukerat-1.11.1" not in di:
    print("nukerat-1.11.1 must be quarantined in both .gitignore and .dockerignore", file=sys.stderr)
    bad += 1
if "skills/edr-bypass-re" not in di:
    print("skills/edr-bypass-re must be excluded in .dockerignore", file=sys.stderr)
    bad += 1

if bad:
    sys.exit(1)
print(f"Validated {sha_count} SHA-256 pins, zero @latest in Dockerfile.from-source, zero curl|sh in CI")
PY
then
  pass "Supply-chain pins & static CI guards valid"
else
  fail "Supply-chain pin / static guard checks failed"
fi

echo
echo "=== 2d. Defensive Knowledge Base (Memory-Research-Autumn/knowledge) ==="
if python3 - "$ROOT_DIR" <<'PY'
import json, pathlib, re, sys

root = pathlib.Path(sys.argv[1]) / "Memory-Research-Autumn" / "knowledge"
man_path = root / "manifest.json"
if not man_path.exists():
    print("MISSING Memory-Research-Autumn/knowledge/manifest.json", file=sys.stderr)
    sys.exit(1)
man = json.loads(man_path.read_text(encoding="utf-8"))
assert man.get("schema_version") == "1.0", "schema_version must be 1.0"
allowed = {"cve", "cwe", "owasp", "policy", "verified_fix"}
docs = man.get("docs", [])
assert len(docs) >= 12, f"expected >=12 docs, got {len(docs)}"
for d in docs:
    rel = d["path"]
    assert not rel.startswith("/") and ".." not in rel and rel.endswith(".md"), f"unsafe path {rel}"
    base = pathlib.Path(rel).name
    assert not re.match(r"^[0-9]", base), f"numeric raw file rejected: {rel}"
    assert d["source_type"] in allowed, f"bad source_type: {d['source_type']}"
    p = (root / rel).resolve()
    assert str(p).startswith(str(root.resolve()) + "/") and p.is_file(), f"missing/escaping {rel}"
    sz = p.stat().st_size
    assert 0 < sz <= 16384, f"size out of bounds ({sz}B) for {rel}"
print(f"Validated {len(docs)} curated knowledge packs (<=16KB each, zero raw numeric refs)")
PY
then
  pass "Memory-Research-Autumn/knowledge manifest & packs valid"
else
  fail "Memory-Research-Autumn/knowledge validation failed"
fi

echo
echo "=== 3. Wordlist hygiene (fetch-seclists.sh --verify-local) ==="
if ./wordlists/fetch-seclists.sh --verify-local; then
  pass "Bundled wordlists hygiene valid"
else
  fail "Bundled wordlists hygiene check failed"
fi
if python3 - "$ROOT_DIR" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1]) / "wordlists"
cpe = json.loads((root / "tech-cpe-map.json").read_text(encoding="utf-8"))
assert cpe.get("mappings") and all("vendor" in m and "product" in m and "signature" in m for m in cpe["mappings"])
refs = json.loads((root / "cve-references.json").read_text(encoding="utf-8"))
assert len(refs.get("primary_feeds", [])) >= 6 and refs.get("ecosystem_advisories")
print(f"Validated tech-cpe-map.json ({len(cpe['mappings'])} mappings) & cve-references.json ({len(refs['primary_feeds'])} primary feeds)")
PY
then
  pass "Defensive JSON reference dictionaries valid"
else
  fail "Defensive JSON reference dictionaries invalid"
fi

echo
echo "=== 4. Relative Markdown links ==="
if python3 - "$ROOT_DIR" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
docs = ["README.md", "MAINTAINER.md", "W-Instalition.md", "Docker-Run.md", "full-clean.md", "Prompt.md", "wordlists/README.md", "Memory-Research-Autumn/AI-memory.md"]
link_re = re.compile(r"\[[^\]]*\]\(([^)]+)\)")

bad = 0
for doc in docs:
    p = root / doc
    if not p.exists():
        continue
    text = p.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), 1):
        for raw_target in link_re.findall(line):
            target = raw_target.strip().split()[0]
            if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            resolved = (p.parent / path_part).resolve()
            if not resolved.exists():
                print(f"BROKEN LINK: {doc}:{lineno} -> {target}", file=sys.stderr)
                bad += 1

if bad:
    sys.exit(1)
print(f"Checked relative links across {len(docs)} root docs")
PY
then
  pass "All checked relative Markdown links resolve"
else
  fail "Broken relative Markdown links detected"
fi

echo
echo "=== 5. Git hygiene (no tracked secrets/runtime data) ==="
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  tracked_bad="$(git ls-files | grep -E '(^|/)\.env$|^artex-docker/keys/|^artex-docker/data/|^scopesentry-docker/data/|^source-artex/data/|^source-artex/dist/|^backups/|\.pem$|\.key$|^W-skills\.zip$|^ARTEX-main\.zip$' || true)"
  if [[ -n "$tracked_bad" ]]; then
    echo "$tracked_bad" >&2
    fail "Sensitive/runtime files are tracked by git"
  else
    pass "No secrets, keys, backups, or runtime data tracked in git"
  fi
else
  warn "git not available; skipped tracked-files hygiene check"
fi

echo
bash -n scripts/cve-offline-sync.sh 2>/dev/null && pass "bash -n scripts/cve-offline-sync.sh" || fail "bash -n scripts/cve-offline-sync.sh"
if python3 -c "import json,yaml; json.load(open('deploy/observability/grafana-dashboard.json')); yaml.safe_load(open('deploy/observability/prometheus.yml')); yaml.safe_load(open('deploy/observability/alerts.yml'))" 2>/dev/null; then
  pass "Observability JSON/YAML configs valid"
else
  fail "Observability JSON/YAML configs invalid"
fi
echo "=== 6. Docker Compose validation ==="
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  if [[ -f docker-compose.yml ]]; then
    if (
      export POSTGRES_PASSWORD=validate-placeholder
      export MONGO_INITDB_ROOT_USERNAME=validate
      export MONGO_INITDB_ROOT_PASSWORD=validate-placeholder
      export REDIS_PASSWORD=validate-placeholder
      docker compose -f docker-compose.yml --profile browser --profile scopesentry --profile scan --profile egress config --quiet
      ARTEX_DOCKERFILE=source-artex/Dockerfile.from-source docker compose -f docker-compose.yml --profile browser --profile scopesentry --profile scan config --quiet
      if [[ -f docker-compose.lab.yml ]]; then
        docker compose -f docker-compose.yml -f docker-compose.lab.yml --profile browser --profile scopesentry --profile scan --profile lab config --quiet
      fi
      if [[ -f docker-compose.gvisor.yml ]]; then
        docker compose -f docker-compose.yml -f docker-compose.gvisor.yml --profile browser config --quiet
      fi
      if [[ -f docker-compose.apparmor.yml ]]; then
        docker compose -f docker-compose.yml -f docker-compose.apparmor.yml --profile browser config --quiet
      fi
      if [[ -f docker-compose.local-llm.yml ]]; then
        docker compose -f docker-compose.yml -f docker-compose.local-llm.yml --profile local-llm config --quiet
        if [[ -f docker-compose.local-llm.nvidia.yml ]]; then
          docker compose -f docker-compose.yml -f docker-compose.local-llm.yml -f docker-compose.local-llm.nvidia.yml --profile local-llm config --quiet
        fi
        if [[ -f docker-compose.local-llm.rocm.yml ]]; then
          docker compose -f docker-compose.yml -f docker-compose.local-llm.yml -f docker-compose.local-llm.rocm.yml --profile local-llm config --quiet
        fi
      fi
      if [[ -f docker-compose.tls.yml ]]; then
        docker compose -f docker-compose.yml -f docker-compose.tls.yml --profile tls config --quiet
      fi
      if [[ -f docker-compose.observability.yml ]]; then
        docker compose -f docker-compose.yml -f docker-compose.observability.yml --profile observability config --quiet
      fi
    ); then
      pass "Unified root docker-compose.yml valid (all profiles & overlays)"
    else
      fail "Unified root docker-compose.yml failed"
    fi
  fi

  if (
    export POSTGRES_PASSWORD=validate-placeholder
    export ARTEX_RUNNER_TOKEN=validate-placeholder-token-0123456789abcdef
    cd artex-docker
    docker compose \
      -f docker-compose.ghcr.yml \
      -f docker-compose.playwright.yml \
      -f docker-compose.local.yml \
      config --quiet
    docker compose \
      -f docker-compose.ghcr.yml \
      -f docker-compose.playwright.yml \
      -f docker-compose.local.yml \
      -f docker-compose.worker-tools.yml \
      config --quiet
  ); then
    pass "ARTEX legacy layered Compose configs valid"
  else
    fail "ARTEX legacy layered Compose configs failed"
  fi

  if (
    export MONGO_INITDB_ROOT_USERNAME=validate
    export MONGO_INITDB_ROOT_PASSWORD=validate-placeholder
    export REDIS_PASSWORD=validate-placeholder
    cd scopesentry-docker
    docker compose -f docker-compose.yml config --quiet
  ); then
    pass "ScopeSentry Compose config valid"
  else
    fail "ScopeSentry Compose config failed"
  fi

  if [[ -f source-artex/docker-compose.dev.yml ]]; then
    if (
      export POSTGRES_PASSWORD=validate-placeholder
      cd source-artex
      docker compose -f docker-compose.dev.yml config --quiet
    ); then
      pass "source-artex dev Compose config valid"
    else
      fail "source-artex dev Compose config failed"
    fi
  fi
else
  warn "docker compose not available; skipped Compose syntax validation"
fi

echo
echo "=== 7. Go static check & optional container linting ==="
if command -v go >/dev/null 2>&1; then
  if (cd source-artex && go vet ./...); then
    pass "go vet ./..."
  else
    fail "go vet ./... failed"
  fi
else
  warn "go not available; skipped go vet"
fi

if grep -nE '^\s*image:.*:latest\s*$' docker-compose.yml >/dev/null 2>&1; then
  warn "Hardcoded :latest image tags found in docker-compose.yml"
else
  pass "No hardcoded :latest image tags in docker-compose.yml"
fi

if command -v hadolint >/dev/null 2>&1; then
  if hadolint --failure-threshold error Dockerfile.playwright-mcp; then
    pass "hadolint Dockerfile.playwright-mcp (no errors)"
  else
    warn "hadolint reported errors on Dockerfile.playwright-mcp"
  fi
else
  warn "hadolint not available; skipped Dockerfile lint"
fi

if command -v trivy >/dev/null 2>&1; then
  if trivy config --quiet --severity HIGH,CRITICAL docker-compose.yml; then
    pass "trivy config docker-compose.yml"
  else
    warn "trivy config reported findings on docker-compose.yml"
  fi
else
  warn "trivy not available; skipped IaC config scan"
fi

echo
if [[ "$errors" -gt 0 ]]; then
  printf '\033[1;31mValidation finished with %d failure(s).\033[0m\n' "$errors" >&2
  exit 1
fi
pass "All validation checks passed."
