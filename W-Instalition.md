# ARTEX Step-by-Step Fresh Installation Guide

Follow **Step 0 → Step 6** in order — no jumping between sections.
No local Go, Node.js, or `.docker-staging/` folder is required on a fresh clone.

```mermaid
flowchart LR
    S0["Step 0\nCheck Tools"] --> S1["Step 1\ngit clone & cd"]
    S1 --> S2["Step 2\n.env & API Keys"]
    S2 --> S3["Step 3\nCreate data/"]
    S3 --> S4["Step 4\nFresh Docker Build"]
    S4 --> S5["Step 5\nMCPs & Smoke Test"]
    S5 --> S6["Step 6\nBrowser Setup"]
```

---

## Step 0 — Check Requirements

Make sure you have `git`, `docker`, `docker compose`, `python3`, **~15 GB free disk**, and **4–8 GB RAM**:

```bash
git --version && docker --version && docker compose version && python3 --version && df -h . && free -h
```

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

---

## Step 3 — Create Persistent `data/` Folders

Required so the non-root ARTEX container (`UID 10001`) can store keys, sessions, transcripts, and ScopeSentry data:

```bash
docker run --rm -v "$PWD/data:/data" postgres:16-alpine sh -c \
  'mkdir -p /data/artex/traffic /data/artex/sessions /data/artex/transcripts \
            /data/keys /data/scopesentry/files /data/scopesentry/images \
            /data/scopesentry/uploads /data/scopesentry/mongodb /data/scopesentry/redis && \
   chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'
```

---

## Step 4 — Fresh Docker Build & Start

```bash
docker compose --profile browser --profile scopesentry up -d --build
```

What to expect:
- **First fresh build takes ~10–20 minutes** because it builds the Next.js UI, Go backend, core security tools, and selected tool packs inside Docker.
- **If PyPI times out** on `checkov`, `semgrep`, or `bbot`, just re-run the exact same command — finished layers are reused from Docker cache.
- You can confirm which Dockerfile is used anytime with `./scripts/setup-env.sh --print-status`.

---

## Step 5 — Connect MCP Servers & Verify Everything

Wait until `artex` is healthy, connect both internal MCP servers, print the generated ScopeSentry login, and run the full health + smoke test:

```bash
until [ "$(docker inspect --format '{{.State.Health.Status}}' artex 2>/dev/null)" = "healthy" ]; do sleep 2; done && \
docker exec artex-postgres psql -U artex -d artex -c "
UPDATE mcp_servers SET transport='http', command=NULL, args='[]'::jsonb, url='http://playwright-mcp:8931/mcp', enabled=true WHERE name='browser';
UPDATE mcp_servers SET transport='http', url='http://scope-sentry:8082/mcp', enabled=true WHERE name='ScopeSentry';
SELECT id, name, transport, url, enabled FROM mcp_servers ORDER BY id;
" && \
docker logs scope-sentry 2>&1 | grep -E "User/Password:|Plugin Key:" || true && \
./scripts/ops.sh doctor && ./scripts/swarm-smoke.sh
```

Expected result:
- **6 healthy containers** (`artex-postgres`, `artex`, `artex-playwright-mcp`, `scopesentry-mongodb`, `scopesentry-redis`, `scope-sentry`)
- **42 skills** loaded in `/app/skills`
- **17 Swarm specialist agents** seeded in PostgreSQL (including `cve_intel_worker` & `remediation_worker`)

> **Note:** On a fresh `Dockerfile.from-source` build, seeing `[MISSING]` in `artex-toolcheck` for extra optional binaries (such as `tlsx`, `naabu`, `cdncheck`, `grype`, `pip-audit`, or `govulncheck`) is normal — the core 7 Go tools (`subfinder`, `httpx`, `dnsx`, `katana`, `ffuf`, `dalfox`, `nuclei`), apt tools, and enabled packs are installed.

---

## Step 6 — First Browser Setup (4 Quick Steps)

1. **ARTEX Admin & LLM** — http://127.0.0.1:8787/
   - Create your admin password.
   - Open **System → LLM**: verify your `.env` provider or add a profile (Format, Base URL, Model, API key) → **Test Connection** → set as default.

2. **ScopeSentry Login & API Key** — http://127.0.0.1:8082/
   - Log in with username **`ScopeSentry`** and the generated password printed in Step 5.
   - Change the default password, then generate an API key (**`ssk_...`**).

3. **Enable MCP Tools** — http://127.0.0.1:8787/system/mcp
   - **`browser`** (`http://playwright-mcp:8931/mcp`, `HTTP` + `ON`): click **Refresh / Discover tools** → enable visibility for `Worker`, `Browser Worker`, `Auto`, `Pentest`, `Retester`.
   - **`ScopeSentry`** (`http://scope-sentry:8082/mcp`, `HTTP` + `ON`): paste `ssk_...` in header **`X-API-Key`** → **Save** → click **Refresh / Discover tools** → enable visibility for `Planner`, `Worker`, `ASM/OSINT Worker`, `Auto`, `Pentest`.

4. **Autumn CVE Intelligence, SBOM & Reports**
   - **CVE Intel** (http://127.0.0.1:8787/function/cve-intel): click **Sync KEV** and **Refresh EPSS** (or **Import JSON** if offline).
   - **SBOM** (http://127.0.0.1:8787/function/sbom): upload CycloneDX/SPDX JSON, run **Scan OSV.dev**, compare snapshots with **Diff Latest 2**.
   - **Dashboard** (http://127.0.0.1:8787/dashboard): check the **Autumn Vulnerability Posture** panel.
   - **New Task Playbook**: select **`cve_vuln_intel_lifecycle`**, then click **Final CVE Report** (`cve_final`) inside the task **Reports** tab.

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
./scripts/setup-env.sh --staged
ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only
docker compose --profile browser --profile scopesentry up -d --build
./scripts/swarm-smoke.sh
```

### Clean wipe & fresh rebuild
Run the wipe commands in [full-clean.md](full-clean.md), then repeat **Step 3 → Step 5** above (add `--no-cache` via `docker compose build --no-cache artex` only if you want zero cached Docker layers).

### Quick Troubleshooting
- **`COPY .docker-staging/bin/ failed`**: run `./scripts/setup-env.sh --from-source` and repeat **Step 4**.
- **`Permission denied` on `data/keys`**: expected from a non-root host shell (`chmod 700`, owned by container UID `10001`). Do not loosen permissions.
- **Change API key later**: re-run `./scripts/setup-env.sh --interactive`, then run `docker compose --profile browser --profile scopesentry up -d artex` (no rebuild needed — restarts with updated `.env`).
- **Force rebuild without cache**: `docker compose build --no-cache artex && docker compose --profile browser --profile scopesentry up -d`.

### Related Guides
- [Docker-Run.md](Docker-Run.md) — daily start, health check, logs, and stop
- [full-clean.md](full-clean.md) — clean wipe, verify clean, and cache prune
- [Prompt.md](Prompt.md) — Wave 0–6 Swarm engagement prompt
