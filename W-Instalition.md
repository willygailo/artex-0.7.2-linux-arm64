# Complete Step-by-Step Installation Guide (`ARTEX Unified` + Optional `Playwright MCP` & `ScopeSentry`)

## Recommended: Unified Single-Build Setup (`0.3.15-unified`)

Complete step-by-step guide to set up **all 6 containers** (plus optional `lab` and `scan` profiles) on a fresh machine using the unified self-contained build from [`source-artex/`](source-artex/) (`artex-unified:0.3.15-unified`, **full English UI & AI**, **15 role-based Swarm specialist workers with Wave 0–6 gating & auto-verification**, **`ingest_scan_output` (11 formats)**, **6 Methodology Playbooks**, **Task-Scoped RoE override**, **PoC Proof Gate & SHA-256 `proof_hash`**, **8-domain Hardening Baseline Scorecard**, **on-demand & stop-time `task_reports` snapshots (`Generate Report` / `Stop & Report`)**, **DB finding deduplication & CWE/OWASP/CVSS/ATT&CK/SLA metadata**, **expanded secret redaction**, non-root **`UID 10001`**, persistent `./data/keys/jwt.key`, **43+ CLI tools**, `/opt/nuclei-templates`, `/opt/wordlists`, **36 skills**, **Playwright MCP**, and **ScopeSentry `v1.9.4`** — zero `ghcr.io/baarai/*` dependency).

### Prerequisites

- **Docker Engine** (24+) + **Docker Compose v2** (`docker compose version`)
- **OpenSSL** (for random passwords)
- **For fast local staging (`./scripts/stage-tools.sh`):** Go `1.26.x`, Node/npm (only if rebuilding UI with `--with-frontend`), and any local recon binaries you want bundled. *If you are on a fresh machine with fast internet and no pre-installed tools, build directly with [`source-artex/Dockerfile.from-source`](source-artex/Dockerfile.from-source) instead.*
- **Disk / RAM:** ~6–8 GB free disk, 8 GB RAM recommended.

### Step 1: Clone & Configure `.env`

```bash
git clone https://github.com/willygailo/artex-0.7.2-linux-arm64.git
cd artex-0.7.2-linux-arm64

cp .env.example .env
chmod 600 .env
```

Generate strong random passwords (paste values directly into `.env` — do **not** put `$(...)` inside `.env`):

```bash
openssl rand -hex 24   # POSTGRES_PASSWORD
openssl rand -hex 24   # MONGO_INITDB_ROOT_PASSWORD
openssl rand -hex 24   # REDIS_PASSWORD
```

Key settings in `.env`:

```dotenv
# Start core only on first boot (faster); change to browser,scopesentry once sidecars are built/pulled
COMPOSE_PROFILES=
ARTEX_VERSION=0.3.15-unified
ARTEX_BIND_ADDR=127.0.0.1

POSTGRES_USER=artex
POSTGRES_PASSWORD=<generated-password>
POSTGRES_DB=artex

# Optional fallback LLM env (also configure a UI profile in Step 5!)
OPENAI_API_KEY=<your-api-key>
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_BASE_URL=https://integrate.api.nvidia.com/v1
ARTEX_LLM_MODEL=qwen/qwen4-35b-a3b

# Hardening, secret redaction, pacing & timeout controls
ARTEX_UNTRUSTED_BOUNDARY=1
ARTEX_REDACT_SECRETS=1
ARTEX_FAILLOOP_REPEAT=3
ARTEX_ANTIPOLL_REPEAT=3
ARTEX_LLM_RESPONSE_HEADER_TIMEOUT=5m
ARTEX_LLM_STREAM_IDLE_TIMEOUT=3m

# Optional Dockerfile build flags (set to 1 when building online)
# INSTALL_SKILL_TOOLS=1       # adds gitleaks, trufflehog, feroxbuster, testssl.sh
# INSTALL_DEVSECOPS_TOOLS=1   # adds trivy, syft, semgrep
# INSTALL_CLOUD_IAC_TOOLS=1   # adds checkov, osv-scanner, grpcurl, websocat

# Required when enabling --profile scopesentry
MONGO_INITDB_ROOT_USERNAME=admin
MONGO_INITDB_ROOT_PASSWORD=<generated-password>
REDIS_PASSWORD=<generated-password>
```

### Step 2: Build & Start Core ARTEX (`artex` + `artex-postgres`)

```bash
# Compile source-artex & stage local recon tools, nuclei-templates, and sqlmap into .docker-staging/
./scripts/stage-tools.sh                          # binary + local tools
ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only  # after UI + Go edits

# Create persistent writable dirs owned by non-root UID 10001
docker run --rm -v "$PWD/data:/data" postgres:16-alpine \
  sh -c 'mkdir -p /data/artex/traffic /data/artex/sessions /data/artex/transcripts /data/keys && chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'

# Build unified image (~15–30s with cached base) and start core stack
docker compose build artex
docker compose up -d

# Optional: include skill tools (gitleaks 8.24.2, trufflehog 3.88.14, feroxbuster 2.11.0, testssl.sh v3.2.5 -> /opt/testssl.sh),
# DevSecOps tools (trivy v0.77.0, syft 1.20.0, semgrep 1.190.0), and Cloud/IaC/API tools (checkov 3.4.15, osv-scanner 1.9.2, grpcurl v1.9.2, websocat 1.14.0)
# → Produces 54 [OK] tools in artex-toolcheck (43 core + 11 optional). Note: .env sets INSTALL_ORIGIN_IP_TOOLS=0 and INCLUDE_BBOT=0 by default.
# INSTALL_SKILL_TOOLS=1 INSTALL_DEVSECOPS_TOOLS=1 INSTALL_CLOUD_IAC_TOOLS=1 docker compose build artex && docker compose up -d artex
```

*(Optional isolated lab target for safe end-to-end Swarm smoke testing — zero internet egress:)*
```bash
docker compose -f docker-compose.yml -f docker-compose.lab.yml --profile lab up -d
```

### Step 3: Start Optional Sidecars (`ScopeSentry` + `Playwright MCP`)

*(Skip or run one at a time on slow internet links to avoid parallel download timeouts.)*

```bash
# ScopeSentry Web UI + MCP (internal :8082/mcp)
docker compose --profile scopesentry up -d scopesentry-mongodb scopesentry-redis scope-sentry

# Standalone Playwright MCP HTTP sidecar (internal :8931/mcp, builds Chromium once)
docker compose --profile browser up -d --build playwright-mcp

# Print ScopeSentry initial admin password (save it & change after login)
docker logs scope-sentry | head -n 40
```

Once both sidecars are up, set `COMPOSE_PROFILES=browser,scopesentry` in `.env` so future `docker compose up -d` starts all 6 containers together automatically.

### Step 4: Verify Stack Health, Swarm Agents & Tools

```bash
docker compose ps
docker exec artex id                                       # expect uid=10001(artex)
docker exec artex ls -lh /app/keys/jwt.key                 # persistent signing key
docker exec artex artex-toolcheck                          # expect tools + 36 skills
curl -sS -o /dev/null -w "UI :8787 -> HTTP %{http_code}\n" http://127.0.0.1:8787/

# Full automated smoke test (health, UI, 36 skills, all 15 Swarm agents in DB, lab reachability)
./scripts/swarm-smoke.sh
./scripts/ops.sh doctor
```

### Step 5: Configure LLM Profile in Web UI (`System → LLM`)

1. Open **`http://127.0.0.1:8787/`** and create your admin password on first run.
2. Go to **System → LLM** and add a profile *(setting `.env` alone configures the fallback engine env, not a selectable UI profile row)*.
   - Example (NVIDIA NIM): Format `openai`, Base URL `https://integrate.api.nvidia.com/v1`, Model `qwen/qwen4-35b-a3b`, paste your API key from `build.nvidia.com/settings/api-keys`.
3. Click **Test Connection** and set it as the default active profile.
4. *(Security note: `v0.3.15` stores `llm_profiles.api_key` in Postgres without `secret.key` encryption at rest — keep `.env` and `./backups/` strictly `chmod 600`.)*

### Step 6: Configure Both HTTP MCP Servers (`System → MCP`)

1. **ScopeSentry API Key:** Open **`http://127.0.0.1:8082`**, log in with the initial password from Step 3, and create an API key (`ssk_...`).
2. **Open `http://127.0.0.1:8787/system/mcp`:**
   - **`browser`:** Switch from `STDIO` (`npx`) to **`HTTP`**, URL **`http://playwright-mcp:8931/mcp`**, toggle **ON**, and check **Visibility** for `Worker`, `Browser Worker`, `Auto`, `Pentest`, and `Retester`.
   - **`ScopeSentry`:** Set **`HTTP`**, URL **`http://scope-sentry:8082/mcp`**, add header **`X-API-Key`** = `ssk_<your-key>` (stored in `mcp_servers.env` JSON), toggle **ON**, and check **Visibility** for `Planner`, `Worker`, `ASM/OSINT Worker`, `Auto`, and `Pentest`.
3. Click **Refresh / Discover tools** on both cards.

*(Optional: verify MCP handshakes directly from inside `artex`.)*

```bash
docker exec artex curl -sS --max-time 5 -X POST http://playwright-mcp:8931/mcp \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"artex-check","version":"1.0"}}}'
```

### Step 7: Run Your First Authorized Swarm Assessment

1. Go to **System → Agents** to verify all **15 Swarm specialist workers** are seeded (`recon_worker`, `service_worker`, `nuclei_worker`, `webapp_worker`, `secrets_worker`, `verifier_worker`, `cms_worker`, `sast_worker`, `browser_worker`, `cloud_worker`, `osint_scope_worker`, `auth_sso_worker`, `iac_k8s_worker`, `realtime_api_worker`, `purple_team_worker`). Optionally assign a dedicated LLM profile per role (defaults to the `Worker` / task LLM when unset).
2. Create a task with your **explicitly authorized** target scope and goal (standard TLDs such as `.ph`, `.io`, and `.com` are allowed by default).
   - For explicitly contracted **`.gov` / `.edu`** targets, open **Task Detail → Overview → Authorization & RoE**, enter Client, Authorization / Ticket Ref, Approver, Expiration Date, Engagement Profile (`Conservative` / `Standard` / `Thorough-Authorized`), and add exact host/IP/URL or bounded CIDR (`/24+` IPv4, `/64+` IPv6) allowlist entries. All overrides are audit-logged.
3. Optional: open [Prompt.md](Prompt.md), replace `{'URL/IP/DOMAIN'}` with your authorized target, and paste the one-shot Wave 0–6 autonomous Swarm prompt into the task Goal.
4. Monitor live progress in the **Swarm Specialists** card on **Task Detail → Overview** (with live Wave 0–6 progress, SSE refresh, and per-role Pause/Resume + `-`/`+` concurrency override).
5. Generate proof-backed reports **anytime**:
   - Click **`Generate Report`** in the Task Detail header while running (saves a `live` snapshot in `task_reports`), or **`Stop & Report`** to pause execution and automatically save an interim `paused` snapshot.
   - Open **Task Detail → Report** to preview safely offline, toggle **Include Appendix: Unverified / Weak-Proof Leads**, and download **HTML (Print-to-PDF)**, **Markdown**, **Evidence ZIP** (includes `SUMMARY_REPORT.md`, `HARDENING_CHECKLIST.md`, `REPORT.html`, `REPORT.sarif.json`, and SHA-256 `PROOF_MANIFEST.txt`), **SARIF 2.1.0**, **JSON**, or **CSV**.
   - Open any finding detail page to inspect its **Proof-of-Concept & Hardening Pack** card (`Proof Grade`, `SHA-256 Proof Hash`, `PoC Steps`, `Reproduce Command`, `Baseline vs. Observed Output`, `Hardening Snippet`, and `Retest Verification Command`).
   - Global cross-task exports also remain available under **Findings → Export**.

### Common Gotchas & Quick Fixes

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `npm ci` fails with `ECONNRESET` during Docker build | Parallel heavy downloads on slow internet | Use `ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only`, then build `playwright-mcp` separately |
| `agents_key_check` SQL error on startup | Custom agent key contains hyphen `-` | Use lowercase letters, digits, and underscores only (`^[a-z][a-z0-9_]*$`, e.g., `recon_worker`) |
| `permission denied` writing `/app/data` or `/app/keys` | Host bind dir owned by `root` instead of `UID 10001` | Re-run the `chown -R 10001:10001 /data/artex /data/keys` command in Step 2 |
| `System → LLM` list is empty despite `.env` key | `llm_profiles` DB table has 0 rows | Add a profile inside **System → LLM** (Step 5) |
| `browser` MCP shows `No tools found yet` | Left on default `STDIO` (`npx`) without Node/Chromium in `artex` | Switch transport to **`HTTP`** at `http://playwright-mcp:8931/mcp` (Step 6) |
| `ScopeSentry` MCP returns `401` | Missing or invalid `X-API-Key` header | Generate `ssk_...` in `:8082` UI and set `X-API-Key` header in `System → MCP` |
| `artex` cannot reach `artex-lab-target` | Started without `docker-compose.lab.yml` overlay | Start with `docker compose -f docker-compose.yml -f docker-compose.lab.yml --profile lab up -d` |
| `.gov` / `.edu` target blocked on contracted task | Missing active RoE or exact allowlist rule | Fill **Authorization & RoE** card + add exact domain/IP/URL or bounded CIDR (`/24+` IPv4) allow rule |
| Need active ScopeSentry scan tasks | Only Web/MCP container running | Start optional worker node: `docker compose --profile scan up -d scopesentry-scan` |
| Backup before upgrades / clean wipe | Protect DB + persistent JWT key | Run `./scripts/ops.sh backup` (creates verified archives under `backups/`) |

### Clean Rebuild vs. Full Fresh Wipe (ARTEX Stack Only)

```bash
# Always back up first (recommended)
./scripts/ops.sh backup

# Safe rebuild (keeps Postgres DB, keys, tasks & settings)
docker compose build artex && docker compose up -d artex
docker image prune -f

# Full fresh wipe / cleanup guide (ARTEX-only, keeps unrelated containers safe):
# See full-clean.md
```

- **Complete ARTEX-only teardown & clean wipe guide:** see [full-clean.md](full-clean.md)
- **Online/CI multi-stage build (no `.docker-staging/`):** use [`source-artex/Dockerfile.from-source`](source-artex/Dockerfile.from-source)
- **Daily operations, tuning vars & backups:** see [Docker-Run.md](Docker-Run.md)

---

## Legacy Prebuilt Stack Setup (`artex-docker/` — `ARTEX 0.7.2` GHCR)

The legacy walkthrough below documents the older prebuilt multi-container GHCR setup preserved under [`artex-docker/`](artex-docker/) and [`scopesentry-docker/`](scopesentry-docker/):

- **ARTEX `0.7.2`** (`http://localhost:8787`) — Web UI, API, recording proxy (`:8788`), PostgreSQL 16, and sandboxed task runner (`artex-runner`)
- **Playwright `browser` MCP** (`http://playwright-mcp:8931/mcp`, internal only) — 25 browser automation tools via Streamable HTTP sidecar
- **ScopeSentry `v1.9.4`** (`http://localhost:8082` + `http://scope-sentry:8082/mcp`) — MongoDB 7, Redis 7, and ScopeSentry Web/MCP server (optional scan worker via `--profile scan`)

> **Authorized Use Only:** ARTEX and ScopeSentry are offensive security tools. Only test systems you own or have explicit written authorization to assess.

---

## Unified Architecture Overview

```mermaid
flowchart LR
  U["Operator Browser"] -->|"http://127.0.0.1:8787"| A["artex (Go + English UI + :8788 proxy)"]
  U -->|"http://127.0.0.1:8082"| S["scope-sentry (Web UI + /mcp)"]
  A --> P["postgres:16-alpine\n(assets, task_roe, dedup findings, 11 specialists)"]
  A -->|"http://playwright-mcp:8931/mcp\n(browser profile)"| B["playwright-mcp (internal sidecar)"]
  A -->|"http://scope-sentry:8082/mcp\nX-API-Key: ssk_..."| S
  A -.->|"docker-compose.lab.yml\n(artex-lab-internal)"| L["artex-lab-target (isolated)"]
  S --> M["scopesentry-mongodb"]
  S --> D["scopesentry-redis"]
```

---

## Prerequisites

- **Docker Engine** (24+ recommended) & **Docker Compose v2** (`docker compose version`)
- **OpenSSL** (to generate random passwords and tokens)
- **Disk space:** ~6–8 GB free (container images + runtime data)
- **RAM:** 8 GB recommended (this setup caps MongoDB at `512m`, Redis at `128m`, ScopeSentry at `384m`, and Playwright MCP at `1536m`)
- **Architecture:** Multi-arch GHCR images support both `linux/amd64` and `linux/arm64`

Check your setup:

```bash
docker version
docker compose version
openssl version
free -h
df -h .
```

*(On **Docker Desktop for Windows/macOS**, you must also layer `docker-compose.desktop.yml` for ARTEX so the agent-isolation self-test passes. Native Linux does not need it. See [README.md](README.md#docker-desktop-on-windows-and-macos).)*

---

## Step 1: Clone the Repository

```bash
git clone https://github.com/willygailo/artex-0.7.2-linux-arm64.git
cd artex-0.7.2-linux-arm64
```

Repository layout:

```text
.
├── artex-docker/
│   ├── .env.example
│   ├── docker-compose.ghcr.yml
│   ├── docker-compose.playwright.yml
│   ├── docker-compose.local.yml
│   ├── docker-compose.worker-tools.yml
│   └── Dockerfile.worker
├── scopesentry-docker/
│   ├── .env.example
│   └── docker-compose.yml
├── scripts/
│   ├── ops.sh
│   ├── stage-tools.sh
│   ├── swarm-smoke.sh
│   └── validate.sh
├── docker-compose.yml
├── docker-compose.lab.yml
├── Docker-Run.md
├── config.example.json
├── README.md
├── skills/
├── wordlists/
└── W-Instalition.md
```

---

## Step 2: Configure & Start ARTEX (`artex-docker/`)

### 2.1 Create `.env`

```bash
cd artex-docker
cp .env.example .env
```

Generate a strong Postgres password and runner token:

```bash
openssl rand -hex 24   # use for POSTGRES_PASSWORD
openssl rand -hex 32   # use for ARTEX_RUNNER_TOKEN
```

Edit `.env` and fill in at minimum these values (paste the generated strings directly — do **not** put `$(...)` inside `.env`):

```dotenv
ARTEX_BIND_ADDR=127.0.0.1
ARTEX_IMAGE_TAG=0.7.2

POSTGRES_USER=artex
POSTGRES_PASSWORD=<paste-generated-24-byte-hex>
POSTGRES_DB=artex

ARTEX_RUNNER_TOKEN=<paste-generated-32-byte-hex>
ARTEX_SANDBOX=required

# Optional: pre-configure an OpenAI-compatible LLM (example: NVIDIA NIM)
# Leave blank if you prefer configuring inside the Web UI.
OPENAI_API_KEY=<your-api-key>
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_BASE_URL=https://integrate.api.nvidia.com/v1
ARTEX_LLM_MODEL=
```

Lock down file permissions:

```bash
chmod 600 .env
```

### 2.2 Pull All ARTEX Images (Important: Include `--profile build-only`)

```bash
# --profile build-only is REQUIRED so artex-worker and artex-egress-proxy are pulled.
# Without them, the stack looks healthy but the first task fails with "No such image".
docker compose -f docker-compose.ghcr.yml --profile build-only pull
```

> **Slow / unstable connection tip:** `ghcr.io/baarai/artex:0.7.2` is ~2 GB compressed (with one ~978 MB layer). If `docker compose pull` fails with `unexpected EOF`, retry `docker pull ghcr.io/baarai/artex:0.7.2` or download the image layers with a resumable tool before continuing.

### 2.3 Start ARTEX + Playwright MCP Sidecar

```bash
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml up -d
```

Check that all 4 containers are running and healthy:

```bash
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml ps
```

Expected services:
- `artex-docker-postgres-1` (`healthy`)
- `artex-docker-artex-runner-1` (`healthy`)
- `artex-docker-playwright-mcp-1` (`Up`, internal port `:8931`)
- `artex-docker-artex-1` (`Up`, `127.0.0.1:8787-8788->8787-8788/tcp`)

### 2.4 First Login (One-Time Setup Token)

Get the setup token printed at startup:

```bash
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml logs artex | grep "Setup token"
```

1. Open **http://localhost:8787**
2. Paste the one-time **Setup token** on `/setup`
3. Create your admin password

### 2.5 Configure Your LLM (Example: NVIDIA NIM / `build.nvidia.com`)

1. Generate an API key at https://build.nvidia.com/settings/api-keys (never commit or share it).
2. In ARTEX, go to **System → LLM** and add or edit a profile:
   - **Format:** `OpenAI`
   - **Base URL:** `https://integrate.api.nvidia.com/v1` *(must end in `/v1`; ARTEX appends `/chat/completions`)*
   - **API Key:** `<your-nvidia-api-key>`
3. Click the **↻** button next to **Model** to load NVIDIA's catalog (`GET /v1/models`) and choose a model that supports tool calling.
4. Click **Test** and **Save**.

---

## Step 3: Enable the `browser` MCP (`Playwright` HTTP Sidecar)

Under `ARTEX_SANDBOX=required` (the secure default), ARTEX refuses to run `stdio` MCP servers directly on the panel container. That is why this repo includes [`artex-docker/docker-compose.playwright.yml`](artex-docker/docker-compose.playwright.yml), which reuses `ghcr.io/baarai/artex:0.7.2` (**zero extra download**) to expose `playwright-mcp` over Streamable HTTP on the internal Docker network.

1. In ARTEX, open **MCP** → click the **`browser`** card.
2. Under **Config**:
   - **Transport:** `http (remote)`
   - **Name:** `browser`
   - **Remote URL:** `http://playwright-mcp:8931/mcp`
   - **Request timeout:** `120`
   - **Request headers:** *(leave empty)*
3. Click **Save** and toggle **`browser`** **ON**.
4. Confirm the card shows connected status and **25 tools discovered** (`mcp__browser__browser_navigate`, `browser_snapshot`, `browser_click`, `browser_take_screenshot`, etc.).
5. Check the **Visibility (granted per agent)** boxes for the agents that should use it (e.g., `Main`, `Worker`, `Penetration Testing`, `Vulnerability Retest`).

> **Security note:** The `playwright-mcp` sidecar runs outside the per-task egress proxy (`artex-egress-<id>`), so use it only on authorized targets.
>
> **Alternative (stricter egress + live CAPTCHA/2FA take-over):** Instead of the HTTP sidecar, you can leave `browser` MCP off and add `ARTEX_SHARED_BROWSER=true` to `artex-docker/.env`, then recreate `artex` with `up -d` to use ARTEX's built-in **Function → Browser** view.

---

## Step 4: Configure & Start ScopeSentry (`scopesentry-docker/`)

ScopeSentry is an **external** asset/recon platform. Because its `docker-compose.yml` attaches to ARTEX's external network (`artex-docker_default`), **always start ARTEX (Step 2) before starting ScopeSentry**.

### 4.1 Create `.env`

```bash
cd ../scopesentry-docker
cp .env.example .env
```

Generate passwords for MongoDB and Redis:

```bash
openssl rand -hex 20   # use for MONGO_INITDB_ROOT_PASSWORD
openssl rand -hex 20   # use for REDIS_PASSWORD
```

Edit `.env`:

```dotenv
MONGO_INITDB_ROOT_USERNAME=admin
MONGO_INITDB_ROOT_PASSWORD=<paste-generated-mongo-password>
REDIS_PASSWORD=<paste-generated-redis-password>
```

Restrict permissions:

```bash
chmod 600 .env
```

### 4.2 Pull & Start ScopeSentry Core Services

The 3 core images (`mongo:7.0.28`, `redis:7.0.11`, `autumn27/scopesentry:latest`) total ~474 MB compressed:

```bash
docker compose -f docker-compose.yml pull
docker compose -f docker-compose.yml up -d
```

*(Optional scan node: `autumn27/scopesentry-scan:latest` is ~731 MB and disabled by default under the `scan` profile. To run distributed scans inside ScopeSentry later: `docker compose -f docker-compose.yml --profile scan up -d`.)*

### 4.3 Get the Initial ScopeSentry Login Password

On first boot, ScopeSentry prints an auto-generated password to its logs:

```bash
docker logs scope-sentry 2>&1 | grep -A 3 "User/Password"
```

1. Open **http://localhost:8082**
2. Log in with username `ScopeSentry` and the generated password from the logs
3. **Change the default password immediately** inside ScopeSentry settings

### 4.4 Create a ScopeSentry API Key & Connect to ARTEX

1. Inside ScopeSentry (`http://localhost:8082`), go to **API Key** management.
2. Create a new key and copy the **`ssk_...`** value (**it is shown only once**).
3. In ARTEX (**http://localhost:8787** → **MCP** → **`ScopeSentry`** card):
   - **Transport:** `http (remote)` *(do **not** switch to `stdio`)*
   - **Name:** `ScopeSentry`
   - **Remote URL:** `http://scope-sentry:8082/mcp` *(use the Docker service name, **not** `127.0.0.1`)*
   - **Request timeout:** `120`
   - **Request headers:**
     ```text
     X-API-Key=ssk_<your-copied-key>
     ```
     *(No spaces around `=`)*
4. Click **Save**, toggle **`ScopeSentry`** **ON**, and grant agent visibility (e.g., `Planner`, `Worker`, `Main`).

*(If you don't want to run ScopeSentry, skip Step 4 completely and leave its toggle **OFF** in ARTEX.)*

---

## Step 5: Verify Everything Works

```bash
# 1. All 7 containers should be Up (postgres, runner, mongodb, redis, scope-sentry healthy)
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"

# 2. Both Web UIs return HTTP 200
curl -sS -o /dev/null -w "ARTEX UI:       HTTP %{http_code}\n" http://127.0.0.1:8787/
curl -sS -o /dev/null -w "ScopeSentry UI: HTTP %{http_code}\n" http://127.0.0.1:8082/

# 3. Internal MCP reachability from inside artex container
docker exec artex-docker-artex-1 curl -sS -o /dev/null -w "Playwright MCP:  HTTP %{http_code}\n" http://playwright-mcp:8931/mcp
docker exec artex-docker-artex-1 curl -sS -o /dev/null -w "ScopeSentry MCP: HTTP %{http_code}\n" http://scope-sentry:8082/mcp
```

Expected responses for step 3:
- `Playwright MCP: HTTP 400` *(normal on bare GET without Streamable HTTP session headers)*
- `ScopeSentry MCP: HTTP 401` *(normal without `X-API-Key` header)*

In the ARTEX Web UI (**http://localhost:8787** → **MCP**):
- **`browser`** → **HTTP**, green/connected, **25 tools**
- **`ScopeSentry`** → **HTTP**, green/connected, tools discovered (`list_projects`, `list_tasks`, `list_assets`, etc.)

---

## Daily Operations (Start / Stop / Reboot)

- **Auto-start on boot:** If Docker is enabled (`sudo systemctl enable --now docker`), all 7 containers use `restart: unless-stopped` and start automatically ~15–30 seconds after login.
- **Manual start / stop:** See [Docker-Run.md](Docker-Run.md). Always start **ARTEX first**, and stop **ScopeSentry first**.

```bash
# Start both stacks
cd artex-docker
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml up -d
cd ../scopesentry-docker
docker compose -f docker-compose.yml up -d

# Stop both stacks (saves RAM when idle)
cd ../scopesentry-docker
docker compose -f docker-compose.yml down
cd ../artex-docker
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml down
```

- **Operations & Verification (Unified Local Build):** Root `update.sh` and `start.sh` were replaced by [`scripts/ops.sh`](scripts/ops.sh), [`scripts/stage-tools.sh`](scripts/stage-tools.sh), [`scripts/swarm-smoke.sh`](scripts/swarm-smoke.sh), and [`scripts/validate.sh`](scripts/validate.sh):

```bash
# Run full preflight check (perms, Compose layers, 29 skills, running health)
./scripts/ops.sh doctor

# Run static repo validation (shell syntax, 29 skills YAML, links, git hygiene, Compose)
./scripts/validate.sh

# Back up Postgres DB + data/keys/ + ScopeSentry MongoDB to ./backups/ (verified)
./scripts/ops.sh backup

# End-to-end Swarm smoke check (UI, 29 skills, all 11 DB agents, toolcheck, lab reachability)
./scripts/swarm-smoke.sh
```

---

## Troubleshooting

| Error / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `No such image: artex-egress-proxy` | Pulled without `--profile build-only` | Run `docker compose -f docker-compose.ghcr.yml --profile build-only pull` |
| `unexpected EOF` while pulling `artex:0.7.2` | Slow/unstable connection dropping the ~978 MB layer | Retry `docker pull ghcr.io/baarai/artex:0.7.2` (or use a resumable downloader) |
| `stdio MCP servers are not started on the panel while ARTEX_SANDBOX=required` | `browser` left on `stdio (local)` | Start `docker-compose.playwright.yml` and switch `browser` to `http (remote)` → `http://playwright-mcp:8931/mcp` |
| `down: http transport is missing a URL` on ScopeSentry | ScopeSentry toggle is ON with blank `Remote URL` | Either start ScopeSentry and set `http://scope-sentry:8082/mcp` + `X-API-Key=ssk_...`, or toggle it **OFF** |
| `network artex-docker_default declared as external, but could not be found` | ScopeSentry started before ARTEX | Start `artex-docker/` first, then `scopesentry-docker/` |
| `401 / 403` on ScopeSentry MCP | Missing/invalid `X-API-Key` header | Use format `X-API-Key=ssk_<key>` (no spaces around `=`) with a valid key from ScopeSentry UI |
| `self-test failed ... Bash can create files in /app/data` | Docker Desktop (Windows/macOS) bind-mount permissions | Add `-f docker-compose.desktop.yml` to ARTEX Compose commands |
| Container `playwright-mcp` cannot connect | Missing `--allowed-hosts` or wrong URL | Use `http://playwright-mcp:8931/mcp` (exact Compose service name) |

---

## Backups & Security Checklist

- **Back up `artex-docker/keys/`** (`secret.key`, `jwt.key`) together with the PostgreSQL dump — without `keys/secret.key`, encrypted LLM API keys and MCP headers cannot be decrypted.
- **Never commit** `.env`, `keys/`, `data/`, or `config.json` (already excluded in [`.gitignore`](.gitignore)).
- Keep `127.0.0.1` port bindings unless you intentionally place a TLS reverse proxy in front (see [README.md](README.md#reverse-proxy-deployment-https--exposing-only-443)).
- Rotate any API keys or passwords if they were ever pasted into logs, screenshots, or chat.
- Remember: `playwright-mcp` sidecar traffic bypasses ARTEX's per-task egress proxy — browse only authorized targets.
