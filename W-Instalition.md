# Complete Step-by-Step Installation Guide (`ARTEX Unified` + Optional `Playwright MCP` & `ScopeSentry`)

## Recommended: Unified Single-Build Setup (`0.3.15-unified`)

This repository now defaults to **one self-contained Docker build** from [`source-artex/`](source-artex/) (`artex-unified:0.3.15-unified`) running as **non-root `UID 10001`** with persistent `./data/keys/jwt.key`, **43 CLI tools**, `/opt/nuclei-templates`, `/opt/wordlists`, and all **23 skills** — zero `ghcr.io/baarai/*` dependency.

```bash
# 1. Configure unified .env (keep mode 600; set COMPOSE_PROFILES=browser,scopesentry to run all 6 containers)
cp .env.example .env && chmod 600 .env
# Fill in POSTGRES_PASSWORD, MONGO_INITDB_ROOT_PASSWORD, REDIS_PASSWORD (+ optional LLM key)

# 2. Compile source-artex & stage local recon binaries, nuclei-templates, and sqlmap
./scripts/stage-tools.sh                 # add --with-frontend after Next.js edits

# 3. Create writable data dirs (for UID 10001) & build/start
docker run --rm -v "$PWD/data:/data" postgres:16-alpine \
  sh -c 'mkdir -p /data/artex /data/keys && chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'
docker compose build artex
docker compose up -d

# 4. Verify health, non-root UID, and installed tools
docker compose ps
docker exec artex id
docker compose run --rm --entrypoint artex-toolcheck artex
```

- **ARTEX Web UI:** `http://127.0.0.1:8787`
- **Recording MITM Proxy:** `http://127.0.0.1:8788`
- **Playwright MCP (internal only, verified live):** `http://playwright-mcp:8931/mcp` (`transport=http`, enabled in `mcp_servers`)
- **ScopeSentry Web UI & MCP (verified live `v1.9.4`):** `http://127.0.0.1:8082` · `http://scope-sentry:8082/mcp` (`env: {"X-API-Key":"ssk_<your-key>"}`, enabled in `mcp_servers`)
- **Active `.env` profiles:** `COMPOSE_PROFILES=browser,scopesentry` (all 6 core + sidecar containers start with a single `docker compose up -d`)
- **LLM DB Profile:** In **System → LLM**, add your provider profile (e.g., `openai` format at `https://integrate.api.nvidia.com/v1` for NVIDIA NIM) — note that `v0.3.15` stores `llm_profiles.api_key` in Postgres directly without `secret.key` encryption, so keep `.env` and `./backups/` at `chmod 600`.
- **MCP Setup Note:** Switch the default `browser` row from `stdio` (`npx`) to `http` (`http://playwright-mcp:8931/mcp`), and set `ScopeSentry` to `http://scope-sentry:8082/mcp` with `X-API-Key` in headers (`env` JSON); check **Visibility** for target agents (`Planning`, `Implementation`, `Auto`, `Penetration testing`, `Vulnerability retesting`).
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

## Architecture Overview

```mermaid
flowchart LR
  U["Operator Browser"] -->|"http://localhost:8787"| A["artex (panel + :8788 proxy)"]
  U -->|"http://localhost:8082"| S["scope-sentry (Web UI + /mcp)"]
  A --> P["postgres:16-alpine"]
  A --> R["artex-runner (sandbox)"]
  R -.->|"per task"| W["artex-worker + artex-egress-proxy"]
  A -->|"http://playwright-mcp:8931/mcp"| B["playwright-mcp (internal sidecar)"]
  A -->|"http://scope-sentry:8082/mcp\nX-API-Key: ssk_..."| S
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
│   └── validate.sh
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

- **Updating from upstream (`./update.sh`):**

> **Important:** Do **not** run `git pull` from `BaaRai/ARTEX` — this repo uses the prebuilt GHCR images and has its own git history. Use [`update.sh`](update.sh) instead.

```bash
# Run full preflight check (perms, Compose layers, skills, running health)
./update.sh doctor

# Check latest GitHub releases + diff upstream Compose templates (read-only)
./update.sh check

# Back up Postgres DB + artex-docker/keys/ + ScopeSentry MongoDB to ./backups/ (verified)
./update.sh backup

# Upgrade ARTEX + runner + worker + egress-proxy + playwright-mcp to a new tag
# (runs backup first, then pulls with --profile build-only and recreates stack)
./update.sh artex 0.7.3

# Upgrade ScopeSentry (keeps custom RAM limits & artex-net)
./update.sh scopesentry

# Diff & merge latest docker-compose.ghcr.yml / .env.example (saves .bak)
./update.sh sync-files
```

*(Tip: `ARTEX_UPDATE_CHECK=1` in `artex-docker/.env` shows a dismissible banner in the ARTEX Web UI whenever a newer GitHub release is published.)*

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
