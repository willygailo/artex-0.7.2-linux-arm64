# ARTEX Step-by-Step Fresh Installation Guide

Follow **Step 0 → Step 4** in order — no jumping between sections.
No local Go, Node.js, or `.docker-staging/` folder is required on a fresh clone.

```mermaid
flowchart LR
    S0["Step 0\nUpdate Tools"] --> S1["Step 1\ngit clone & cd"]
    S1 --> S2["Step 2\n.env & API Keys"]
    S2 --> S3["Step 3\n./scripts/install.sh"]
    S3 --> S4["Step 4\nBrowser Setup"]
```

---

## Step 0 — Install / Update Requirements First

Update your core tools (`git`, `python3`, `docker`, `docker compose`, `docker buildx`, `curl`, `jq`, `nano`) before cloning. Host `go` and `node` are **not required** (`Dockerfile.from-source` builds them inside Docker).

### Kali Linux Rolling *(recommended: keep native `docker.io`)*
> **Warning:** Do **not** add Docker's `docker-ce` repo with codename `kali-rolling` or mix `docker-ce` with `docker.io`.

```bash
sudo apt-get update && \
sudo apt-get install --only-upgrade -y \
  git python3 python3-pip python3-venv \
  docker.io docker-compose docker-buildx \
  curl ca-certificates jq nano openssl && \
sudo systemctl enable --now docker
```
*(If any tool above is missing on a fresh Kali install, replace `--only-upgrade` with normal `install -y`.)*

### Ubuntu / Debian *(official Docker Engine repo — not for Kali)*

```bash
sudo apt-get update && \
sudo apt-get install -y \
  git python3 python3-pip python3-venv \
  curl ca-certificates jq nano openssl gnupg

sudo install -m 0755 -d /etc/apt/keyrings
. /etc/os-release
sudo curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update && \
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin && \
sudo usermod -aG docker "$USER" && \
sudo systemctl enable --now docker
# Log out and back in so the docker group takes effect (or run: newgrp docker)
```

### Verify versions, disk (~15 GB free) & RAM (4–8 GB; close heavy apps on 8 GB hosts)

```bash
git --version && python3 --version && pip3 --version && \
docker --version && docker compose version && docker buildx version && \
curl --version | head -n1 && jq --version && nano --version | head -n1 && \
systemctl is-active docker && df -h / && free -h
```

> **Tip:** Container base images (`python:3.12-slim-bookworm`, `node:22-bookworm-slim`, `golang:1.26.3-bookworm`, `postgres:16-alpine`, `mongo:7.0.28`, `redis:7.0.11`) stay pinned for compatibility. When rebuilding later, pass `--pull` (`docker compose build --pull artex`) to pull latest patch updates safely.

---

## Step 1 — Clone the Repo & Enter the Folder

```bash
git clone https://github.com/willygailo/artex-0.7.2-linux-arm64.git
cd artex-0.7.2-linux-arm64
```

---

## Step 2 — Setup `.env` (Passwords, API Keys & Settings)

`./scripts/setup-env.sh` automatically:
- Creates `.env` with `chmod 600` (private to your user).
- Generates strong random passwords for PostgreSQL, MongoDB, and Redis.
- Auto-selects `source-artex/Dockerfile.from-source` on a fresh clone (or `source-artex/Dockerfile` if `.docker-staging/` exists locally).
- Turns on `COMPOSE_PROFILES=browser,scopesentry` plus the recommended safety and CVE intelligence defaults (`ARTEX_UNTRUSTED_BOUNDARY=1`, `ARTEX_REDACT_SECRETS=1`, `ARTEX_CVE_INTEL_ONLINE=1`).

### Option A — Easiest (Recommended): Guided Interactive Wizard

API keys are entered with **hidden input** (not echoed on screen and not saved in shell history):

```bash
./scripts/setup-env.sh --interactive --print-status
```

The wizard walks you through:
1. `TIMEZONE` (press Enter to keep `Asia/Manila`).
2. Optional CVE/SBOM pack (`grype` + `pip-audit`, default `n` to keep the first build faster).
3. **LLM Provider** (`1` Skip & configure later in Web UI, `2` Anthropic Claude, `3` OpenAI, `4` Custom OpenAI-compatible like OpenRouter/DeepSeek/Groq/Ollama).
4. Optional `NVD_API_KEY` ([get free key](https://nvd.nist.gov/developers/request-an-api-key)) and `GITHUB_TOKEN` ([fine-grained token](https://github.com/settings/personal-access-tokens/new) or [classic token](https://github.com/settings/tokens/new) — press Enter to skip; free anonymous mode works without them).

### Option B — Manual Edit with `nano .env`

```bash
./scripts/setup-env.sh --print-status
nano .env
```

Set **one** LLM option below (or leave all LLM keys blank and configure them later inside **System → LLM** in the browser):

```dotenv
# Example 1: Anthropic Claude (default model: claude-opus-4-8)
ARTEX_LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-...
ARTEX_LLM_MODEL=

# Example 2: OpenAI (default model: gpt-4o; or ARTEX_LLM_PROVIDER=openai-responses for gpt-5)
ARTEX_LLM_PROVIDER=openai
OPENAI_API_KEY=sk-...
ARTEX_LLM_MODEL=

# Example 3: Custom OpenAI-compatible (OpenRouter, DeepSeek, Groq, Ollama, etc.)
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_BASE_URL=https://openrouter.ai/api/v1
ARTEX_LLM_MODEL=openai/gpt-4o-mini
OPENAI_API_KEY=sk-or-...
```

Optional CVE Intelligence API keys (both work anonymously when blank; adding keys only increases API rate limits):

- **NVD API Key (free)**: https://nvd.nist.gov/developers/request-an-api-key
- **GitHub Token (free, read-only public advisories — no repo scopes needed)**:
  - Fine-grained (recommended): https://github.com/settings/personal-access-tokens/new
  - Classic: https://github.com/settings/tokens/new

```dotenv
# Free key: https://nvd.nist.gov/developers/request-an-api-key
NVD_API_KEY=
# Free token (no repo scopes needed for public GHSA advisories):
# https://github.com/settings/personal-access-tokens/new
GITHUB_TOKEN=
```

Save in `nano` with **`Ctrl+O` → `Enter` → `Ctrl+X`**.

> **Leave these auto-generated / safety keys as-is:**
>
> | Variable | Value | Why |
> | :--- | :---: | :--- |
> | `POSTGRES_PASSWORD`, `MONGO_INITDB_ROOT_PASSWORD`, `REDIS_PASSWORD` | *(auto-generated)* | Strong random DB passwords created by `setup-env.sh` |
> | `ARTEX_DOCKERFILE` | *(auto-selected)* | Picks `Dockerfile.from-source` on fresh clones, `Dockerfile` when `.docker-staging/` exists |
> | `ARTEX_BIND_ADDR` | `127.0.0.1` | Keeps Web UIs local-only (not exposed to your LAN/internet) |
> | `ARTEX_UNTRUSTED_BOUNDARY` | `1` | Frames external tool output as untrusted data |
> | `ARTEX_REDACT_SECRETS` | `1` | Masks keys, tokens, cookies, and JWTs in reports/notifications |
> | `ARTEX_CVE_INTEL_ONLINE` | `1` | Enables cached live CVE feeds (`0` = offline cache/import only) |
> | `REQUIRE_TOOL_SHA256` | `1` | Fail-closed dual-arch SHA-256 verification against `deploy/tool-pins.env` |
> | `ARTEX_KB_AUTOSEED` | `1` | Auto-seeds the 12 curated knowledge packs into `kb_documents` on startup |
> | `ARTEX_AUTO_CHAIN_SEVERITIES` | `critical,high` | Confirmed severities auto-chained into Wave 6 (`is_kev=true` always included; `off` disables) |

---

## Step 3 — One-Command Full Fresh Docker Build & Setup

After setting up `.env`, run **one command**:

```bash
./scripts/install.sh
```

What `./scripts/install.sh` does automatically (safe & idempotent — never deletes data, never uses `sudo`, never prints `.env` secrets):
1. Runs pre-flight checks (`docker`, `docker compose`, `python3`, `curl`, daemon reachability, free disk, available RAM, and required bind mounts: `skills/`, `wordlists/`, `Memory-Research-Autumn/AI-memory.md`).
2. Checks `.env` and `ARTEX_DOCKERFILE` (auto-creates safe defaults if `.env` was skipped; auto-switches to `source-artex/Dockerfile.from-source` if `.docker-staging/` is missing).
3. Creates persistent `./data/` folders with `UID 10001` and `chmod 700 data/keys` via `postgres:16-alpine`.
4. Builds & starts all services enabled by `COMPOSE_PROFILES` (with automatic retry on transient PyPI/network timeouts).
5. Waits until **every enabled container** (`artex-postgres`, `artex`, plus `artex-playwright-mcp` & `scope-sentry` when enabled) is **healthy**.
6. Idempotently wires `browser` and `ScopeSentry` MCP servers using `POSTGRES_USER` & `POSTGRES_DB` from `.env` (preserving any existing `X-API-Key`).
7. Prints the initial generated ScopeSentry login and runs `./scripts/ops.sh doctor && ./scripts/swarm-smoke.sh`.

Optional flags:

```bash
./scripts/install.sh --no-cache --pull   # zero cached layers + latest patch base layers
./scripts/install.sh --with-cve-tools    # include optional grype + pip-audit
./scripts/install.sh --dry-run           # preview every step safely without mutating anything
./scripts/install.sh --help              # list all flags
```

Expected result:
- **6 healthy containers** (`artex-postgres`, `artex`, `artex-playwright-mcp`, `scopesentry-mongodb`, `scopesentry-redis`, `scope-sentry`)
- **47 host / 46 mounted skills** loaded in `/app/skills` (`skills/edr-bypass-re` quarantined)
- **15 hardening policy packs** in `/app/policies/hardening` + **12 curated KB packs** (`ARTEX_KB_AUTOSEED=1`)
- **8 built-in playbooks** (incl. `authorized_lifecycle_v2` & `cve_vuln_intel_lifecycle`)
- **17 Swarm specialist agents** seeded in PostgreSQL (including `cve_intel_worker` & `remediation_worker`)

> **Notes:**
> - **First fresh build takes ~10–20 minutes** on `Dockerfile.from-source`. If PyPI times out on `checkov`/`semgrep`/`bbot`, `install.sh` retries once automatically (or just re-run `./scripts/install.sh` — completed layers stay cached).
> - On a fresh `Dockerfile.from-source` build, seeing `[MISSING]` in `artex-toolcheck` for extra optional binaries (such as `tlsx`, `naabu`, `cdncheck`, `grype`, `pip-audit`, or `govulncheck`) is normal — the core 7 Go tools (`subfinder`, `httpx`, `dnsx`, `katana`, `ffuf`, `dalfox`, `nuclei`), apt tools, and enabled packs are installed.

---

## Step 4 — First Browser Setup (4 Quick Steps)

1. **ARTEX Admin & LLM** — http://127.0.0.1:8787/
   - Create your admin password.
   - Open **System → LLM**: verify your `.env` provider or add a profile (Format, Base URL, Model, API key) → **Test Connection** → set as default.

2. **ScopeSentry Login & API Key** — http://127.0.0.1:8082/
   - Retrieve the generated username and initial password from container logs:
     ```bash
     docker logs scope-sentry 2>&1 | grep -E "User/Password:|Plugin Key:" | tail -n 10
     ```
     *(If nothing appears, an existing `./data/scopesentry/mongodb` database was reused — log in with your previous ScopeSentry password.)*
   - Log in with username **`ScopeSentry`** and that password.
   - Change the default password immediately, then generate an API key (**`ssk_...`**).

3. **Enable MCP Tools** — http://127.0.0.1:8787/system/mcp
   - **`browser`** (`http://playwright-mcp:8931/mcp`, `HTTP` + `ON`): click **Refresh / Discover tools** → enable visibility for `Worker`, `Browser Worker`, `Auto`, `Pentest`, `Retester`.
   - **`ScopeSentry`** (`http://scope-sentry:8082/mcp`, `HTTP` + `ON`): paste `ssk_...` in header **`X-API-Key`** → **Save** → click **Refresh / Discover tools** → enable visibility for `Planner`, `Worker`, `ASM/OSINT Worker`, `Auto`, `Pentest`.

4. **Autumn CVE Intelligence, SBOM & Reports**
   - **CVE Intel** (http://127.0.0.1:8787/function/cve-intel): click **Sync KEV** and **Refresh EPSS** (or **Import JSON** if offline).
   - **SBOM** (http://127.0.0.1:8787/function/sbom): upload CycloneDX/SPDX JSON, run **Scan OSV.dev**, compare snapshots with **Diff Latest 2**.
   - **Dashboard** (http://127.0.0.1:8787/dashboard): check the **Autumn Vulnerability Posture** panel.
   - **New Task Playbooks**:
     - **`authorized_lifecycle_v2`**: 6-phase authorized lifecycle with structured `rationale`, `fallback`, `assumptions`, `risk_gate` (`read_only` | `requires_approval`), opt-in `strict_wave_gates`, Wave 6 auto-chaining, and `likelihood × impact` exposure paths in **Surface** & **Reports**.
     - **`cve_vuln_intel_lifecycle`**: Full 01–100 CVE discovery & remediation workflow, then click **Final CVE Report** (`cve_final`) inside the task **Reports** tab.

---

## Appendix — Returning User Cheat Sheet

### Update `.env` safely after `git pull`
Preserves all existing passwords, API keys, and custom edits while appending only newly added keys:
```bash
./scripts/setup-env.sh --print-status
# Optional: re-open the wizard to change API keys/options (Enter keeps existing values)
./scripts/setup-env.sh --interactive --print-status
```

### Fast local rebuild after editing Go or UI code (when `.docker-staging/` exists)
```bash
# Go backend only (reuses existing server/webui/dist):
./scripts/stage-tools.sh --binary-only
./scripts/install.sh --staged

# Go backend + Next.js static UI:
ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only
./scripts/install.sh --staged
```

### Clean wipe & fresh rebuild
Run the wipe commands in [full-clean.md](full-clean.md), then run **Step 3**:
```bash
./scripts/install.sh --no-cache --pull
```

### Quick Troubleshooting
- **`COPY .docker-staging/bin/ failed`**: `./scripts/install.sh` auto-switches to `Dockerfile.from-source` when `.docker-staging/` is missing; or run `./scripts/setup-env.sh --from-source` manually.
- **`Permission denied` on `data/keys`**: expected from a non-root host shell (`chmod 700`, owned by container UID `10001`). Do not loosen permissions.
- **Change API key later**: re-run `./scripts/setup-env.sh --interactive`, then run `docker compose --profile browser --profile scopesentry up -d artex` (no rebuild needed — restarts with updated `.env`).
- **Preview every install command without building**: `./scripts/install.sh --dry-run`.

### Related Guides
- [Docker-Run.md](Docker-Run.md) — daily start, health check, logs, rebuild, and stop
- [full-clean.md](full-clean.md) — clean wipe, verify clean, and cache prune
- [README.md — Swarm, playbooks & reporting](README.md#swarm-playbooks--reporting) — 8 built-in playbooks incl. `authorized_lifecycle_v2` (`GET /api/playbooks`)
