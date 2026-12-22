# ARTEX Install, `.env` Upgrade & Fresh Rebuild Guide

Clear step-by-step instructions for **fresh clones**, **safe `.env` setup/upgrades**, and **fresh Docker rebuilds**.

---

## 1. Fresh Clone & First Install (New Machine)

> Works with **zero local Go, Node.js, or `.docker-staging/`** — `./scripts/setup-env.sh` automatically selects `source-artex/Dockerfile.from-source` when `.docker-staging/` is missing. First build takes **~10–20 minutes** (downloads & compiles tools).

### Step 1 — Clone repo & generate `.env` + persistent `data/` folders

```bash
git clone https://github.com/willygailo/artex-0.7.2-linux-arm64.git
cd artex-0.7.2-linux-arm64

# Generate .env with random passwords, recommended flags ON & auto-selected Dockerfile (chmod 600)
./scripts/setup-env.sh --print-status

# Create persistent data folders (UID 10001)
docker run --rm -v "$PWD/data:/data" postgres:16-alpine sh -c \
  'mkdir -p /data/artex/traffic /data/artex/sessions /data/artex/transcripts \
            /data/keys /data/scopesentry/files /data/scopesentry/images \
            /data/scopesentry/uploads /data/scopesentry/mongodb /data/scopesentry/redis && \
   chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'
```

### Step 2 — Build & start all 6 containers

```bash
docker compose --profile browser --profile scopesentry up -d --build
```

### Step 3 — Wait until `artex` is healthy & connect both MCP servers

```bash
until [ "$(docker inspect --format '{{.State.Health.Status}}' artex 2>/dev/null)" = "healthy" ]; do sleep 2; done
docker exec artex-postgres psql -U artex -d artex -c "
UPDATE mcp_servers SET transport='http', command=NULL, args='[]'::jsonb, url='http://playwright-mcp:8931/mcp', enabled=true WHERE name='browser';
UPDATE mcp_servers SET transport='http', url='http://scope-sentry:8082/mcp', enabled=true WHERE name='ScopeSentry';
SELECT id, name, transport, url, enabled FROM mcp_servers ORDER BY id;
"
```

### Step 4 — Print ScopeSentry login & run full verification

```bash
docker logs scope-sentry 2>&1 | grep -E "User/Password:|Plugin Key:" || true
./scripts/ops.sh doctor && ./scripts/swarm-smoke.sh
```

> Expected result: **6 healthy containers**, **42 skills**, **17 Swarm specialist agents** (incl. `cve_intel_worker` & `remediation_worker`), and **9 wordlist entries**.

---

## 2. `.env` Setup & Upgrade (Existing Repo)

Use `./scripts/setup-env.sh` anytime you pull updates — it **preserves** your existing passwords, LLM keys, and custom edits while safely adding any missing keys and fixing `chmod 600 .env` (never prints secrets):

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64

# Safe upgrade + show non-secret status summary
./scripts/setup-env.sh --print-status

# Optional: switch build mode or enable extra CVE/SBOM tools (grype + pip-audit)
./scripts/setup-env.sh --with-cve-tools --print-status
./scripts/setup-env.sh --from-source --print-status   # force Dockerfile.from-source
./scripts/setup-env.sh --staged --print-status        # force local .docker-staging/ build
```

| Variable | Default | Purpose |
| :--- | :---: | :--- |
| `ARTEX_DOCKERFILE` | *(auto)* | `source-artex/Dockerfile` (fast staged build) or `source-artex/Dockerfile.from-source` (fresh clone) |
| `ARTEX_UNTRUSTED_BOUNDARY` | `1` | Frames external tool output as untrusted data (keep `1`) |
| `ARTEX_REDACT_SECRETS` | `1` | Masks keys, tokens, cookies & JWTs in reports/notifications (keep `1`) |
| `ARTEX_CVE_INTEL_ONLINE` | `1` | Live cached CVE feeds (NVD, CVE.org, KEV, OSV, GHSA, EPSS); `0` = offline cache/import only |
| `INSTALL_CVE_TOOLS` | `0` | Set `1` (or `--with-cve-tools`) before rebuild to add optional `grype` + `pip-audit` |
| `NVD_API_KEY` | *(empty)* | Optional: raises NVD API v2.0 rate limit (works anonymously when empty) |
| `GITHUB_TOKEN` | *(empty)* | Optional: raises GitHub Advisory API rate limit (works anonymously when empty) |

---

## 3. Fresh Rebuild Workflows

Pick the exact scenario that matches what you are doing:

### A. Rebuild after pulling/editing Go or UI code (fast local staged build)
*(Use when `.docker-staging/bin/` and `.docker-staging/opt/` already exist on this machine.)*

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
./scripts/setup-env.sh --staged
ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only
docker compose --profile browser --profile scopesentry up -d --build
./scripts/swarm-smoke.sh
```

### B. Clean wipe + fresh rebuild (after [`full-clean.md`](full-clean.md))
*(Resets containers, volumes, networks, images, and `./data/` while keeping `.env`, source code, skills, and wordlists.)*

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
./scripts/setup-env.sh --print-status

# Recreate empty data folders with required UID 10001 permissions
docker run --rm -v "$PWD/data:/data" postgres:16-alpine sh -c \
  'mkdir -p /data/artex/traffic /data/artex/sessions /data/artex/transcripts \
            /data/keys /data/scopesentry/files /data/scopesentry/images \
            /data/scopesentry/uploads /data/scopesentry/mongodb /data/scopesentry/redis && \
   chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'

# Build & start (add --no-cache to `docker compose build --no-cache artex` if you want zero cached layers)
docker compose --profile browser --profile scopesentry up -d --build
```
Then run **Step 3 & Step 4** from Section 1 above to reconnect MCPs and verify health.

### C. Full rebuild from source (no `.docker-staging/`, no local Go/Node needed)

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
./scripts/setup-env.sh --from-source --print-status
docker compose build --no-cache artex
docker compose --profile browser --profile scopesentry up -d
```
Then run **Step 3 & Step 4** from Section 1 above.

---

## 4. Browser Setup (4 Short Steps)

1. **ARTEX Admin & LLM** — http://127.0.0.1:8787/
   - Create your admin password.
   - Go to **System → LLM** → add profile (Format, Base URL, Model, API key) → **Test Connection** → set as default.

2. **ScopeSentry Login & API Key** — http://127.0.0.1:8082/
   - Log in with username **`ScopeSentry`** and the generated password from Step 4.
   - Change the password, then generate an API key (**`ssk_...`**).

3. **Connect MCP Servers** — http://127.0.0.1:8787/system/mcp
   - **`browser`** (`http://playwright-mcp:8931/mcp`, `HTTP` + `ON`): click **Refresh / Discover tools** → enable visibility for `Worker`, `Browser Worker`, `Auto`, `Pentest`, `Retester`.
   - **`ScopeSentry`** (`http://scope-sentry:8082/mcp`, `HTTP` + `ON`): paste `ssk_...` in header **`X-API-Key`** → **Save** → click **Refresh / Discover tools** → enable visibility for `Planner`, `Worker`, `ASM/OSINT Worker`, `Auto`, `Pentest`.

4. **Autumn CVE Intelligence, SBOM & Reports**
   - **CVE Intel** (http://127.0.0.1:8787/function/cve-intel): click **Sync KEV** and **Refresh EPSS** (or **Import JSON** if offline).
   - **SBOM** (http://127.0.0.1:8787/function/sbom): upload CycloneDX/SPDX JSON, run **Scan OSV.dev**, compare snapshots with **Diff Latest 2**.
   - **Dashboard** (http://127.0.0.1:8787/dashboard): check the **Autumn Vulnerability Posture** panel.
   - **New Task Playbook**: choose **`cve_vuln_intel_lifecycle`**, then click **Final CVE Report** (`cve_final`) inside the task **Reports** tab.

---

## 5. Quick Troubleshooting & Other Guides

- **`COPY .docker-staging/bin/ failed` on a fresh clone**: run `./scripts/setup-env.sh --from-source` and rebuild (`docker compose --profile browser --profile scopesentry up -d --build`).
- **PyPI `ReadTimeoutError` during `checkov` / `semgrep` / `bbot`**: re-run the same `docker compose build artex` command — earlier completed layers are reused from Docker cache.
- **`Permission denied` on `data/keys`**: expected from non-root host shell (`chmod 700`, owned by container UID `10001`). Do not loosen permissions.
- **Related guides**: [Docker-Run.md](Docker-Run.md) (daily run/check/stop) · [full-clean.md](full-clean.md) (clean wipe & cache prune) · [Prompt.md](Prompt.md) (Wave 0–6 Swarm prompt).
