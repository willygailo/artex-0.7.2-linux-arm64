# ARTEX Unified Docker Run Guide

Run all unified Compose commands directly from the repository root:

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
```

## Unified Single Build (Non-Root UID 10001, Persistent `jwt.key`, Zero GHCR ARTEX Dependency)

The root [`docker-compose.yml`](docker-compose.yml) builds [`source-artex/`](source-artex/) (`0.3.15-unified`: Go backend + embedded Next.js UI + hardening guards + LLM timeouts + `ARTEX_PG_*` DSN assembly + `ARTEX_JWT_KEY_DIR`), bundles all **23 skills** from [`skills/`](skills/), [`wordlists/`](wordlists/), **27+ Linux Go recon binaries**, `nuclei-templates`, `sqlmap`, and Debian web/TLS/DNS packages into **one non-root (`10001:10001`) image** (`artex-unified:0.3.15-unified`).

```bash
# 1. Configure unified .env (keep mode 600; COMPOSE_PROFILES= starts core immediately)
cp .env.example .env && chmod 600 .env

# 2. Prepare local staging (binary + local recon tools/templates/sqlmap)
./scripts/stage-tools.sh              # add --with-frontend after Next.js edits

# 3. Ensure writable bind dirs for UID 10001, then build & start
mkdir -p data/artex data/keys
docker compose build artex
docker compose up -d

# 4. Check status, health, and installed tools
docker compose ps
docker compose run --rm --entrypoint artex-toolcheck artex
```

*(For clean CI / online builds from source without `.docker-staging/`, use `source-artex/Dockerfile.from-source`.)*

### Profiles & Build Toggles (`.env`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `COMPOSE_PROFILES` | `browser,scopesentry` *(active in `.env`)* | Blank in `.env.example` for fast core-only first boot; set `browser,scopesentry` (and optional `scan`) once built/pulled |
| `INSTALL_ORIGIN_IP_TOOLS` | `0` | Set `1` to clone/build 4 audited origin-IP repos when network is fast |
| `INCLUDE_BBOT` | `0` | Set `1` to install `bbot` in isolated `/opt/bbot` venv |
| `ARTEX_UNTRUSTED_BOUNDARY` | `1` | Nonce-based prompt-injection framing for external tool outputs |
| `ARTEX_FAILLOOP_REPEAT` | `3` | Identical-error threshold before injecting loop-guard pivot hint |
| `ARTEX_ANTIPOLL_REPEAT` | `3` | Identical-poll threshold before injecting anti-poll hint (`0` disables) |
| `ARTEX_ANTIPOLL_EXTRA_TOOLS` | *(empty)* | Comma-separated extra tool names/prefixes (`foo_*`) for anti-poll |
| `ARTEX_NOISE_PROFILE` | `off` | Worker pacing directive (`off` \| `quiet` \| `balanced` \| `aggressive`) |
| `ARTEX_TARGET_USER_AGENT` | *(empty)* | Custom HTTP User-Agent directive injected into worker prompts |
| `ARTEX_TASK_BUDGET_TURNS` | `0` | Fallback max turns for `planner` / `mainagent` when DB row is `0` |
| `ARTEX_INTENT_BUDGET_TURNS` | `0` | Fallback max turns for `worker` when DB row is `0` |
| `ARTEX_LLM_RESPONSE_HEADER_TIMEOUT` | `5m` | Max wait for LLM HTTP response headers |
| `ARTEX_LLM_STREAM_IDLE_TIMEOUT` | `3m` | Max idle gap between SSE chunks before aborting stalled stream |
| `ARTEX_JWT_KEY_DIR` | `/app/keys` | Persistent directory for `jwt.key` (mounted from `./data/keys`) |

### Unified URLs & Persistent Data

- **ARTEX Web UI:** http://127.0.0.1:8787
- **Recording MITM Proxy:** `http://127.0.0.1:8788`
- **Playwright MCP (internal only):** `http://playwright-mcp:8931/mcp` (`--profile browser`)
- **ScopeSentry Web UI:** http://127.0.0.1:8082 (`--profile scopesentry`)
- **ScopeSentry MCP (internal only):** `http://scope-sentry:8082/mcp` (`--profile scopesentry`)
- **Persistent data:** `./data/artex/`, `./data/keys/` (`jwt.key`), `./data/scopesentry/`, and Docker volume `artex_pgdata`

### Unified Logs, Backup & Lifecycle

```bash
docker compose logs -f artex
docker compose --profile browser up -d playwright-mcp
docker compose --profile scopesentry up -d scopesentry-mongodb scopesentry-redis scope-sentry
docker compose down                 # stop unified stack (keeps data & volumes)
./scripts/stage-tools.sh --binary-only && docker compose build artex && docker compose up -d
./update.sh backup                  # verified dump of artex-postgres + data/keys/ (+ ScopeSentry if running)
./scripts/validate.sh               # validate scripts, 23 skills, links, git hygiene & Compose configs
```

---

## Legacy Prebuilt Stack Reference (`artex-docker/`)

Run legacy Compose commands below from the `artex-docker/` directory:

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64/artex-docker
```

> **Note:** Always layer `-f docker-compose.ghcr.yml`, `-f docker-compose.playwright.yml`, and `-f docker-compose.local.yml` together so `playwright-mcp` (`http://playwright-mcp:8931/mcp`), the read-only `../skills:/app/skills:ro` mount, healthchecks, and extra `.env` pass-throughs stay active. Add `-f docker-compose.worker-tools.yml` (or set `ARTEX_USE_CUSTOM_WORKER=1` in `.env` when using `./update.sh`) if you built `Dockerfile.worker`.

## Status & Logs

```bash
# View container status
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml ps

# Follow ARTEX logs
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml logs -f artex

# Follow runner, browser MCP sidecar, or database logs
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml logs -f artex-runner
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml logs -f playwright-mcp
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml logs -f postgres

# Show the first-run setup token (only printed before admin password is set)
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml logs artex | grep "Setup token"
```

## Start / Stop / Restart

```bash
# Stop the stack
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml down

# Start the stack
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml up -d

# Restart only the panel container (use `up -d` after editing .env)
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml restart artex
```

## Operations, Doctor & Updates (from repo root)

Use `./update.sh` (do **not** `git pull` from `BaaRai/ARTEX`):

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
./update.sh doctor           # check .env perms, arch, Compose layers, skills & UI health
./update.sh check            # compare local vs latest releases & Compose diffs
./update.sh backup           # back up Postgres DB + keys/ + ScopeSentry MongoDB (gzip/tar verified)
./update.sh artex 0.7.3      # backup, bump ARTEX_IMAGE_TAG, pull (--profile build-only) & restart
./update.sh scopesentry      # pull latest ScopeSentry & restart (keeps RAM limits & log rotation)
./update.sh sync-files       # diff & update upstream ghcr/.env.example (keeps local overlays safe)
./scripts/validate.sh        # validate skills YAML, doc links, shell syntax, git hygiene & Compose
```

## Autonomous Red Team Tuning Presets (`artex-docker/.env`)

Recreate containers with `up -d` after editing `.env`:

```dotenv
# Pacing / noise governor for targets: off | quiet | balanced | aggressive
ARTEX_NOISE_PROFILE=balanced

# Run budgets (0/unset = unlimited; practical floor is >70000 tokens per task)
ARTEX_TASK_BUDGET_TOKENS=250000
ARTEX_TASK_BUDGET_TURNS=60
ARTEX_INTENT_BUDGET_TOKENS=60000
ARTEX_INTENT_BUDGET_TURNS=15

# Anti-loop guards (prevents stuck autonomous workers)
ARTEX_ANTIPOLL_REPEAT=3
ARTEX_FAILLOOP_REPEAT=3

# LLM stall protection
ARTEX_LLM_RESPONSE_HEADER_TIMEOUT=5m
ARTEX_LLM_STREAM_IDLE_TIMEOUT=3m

# Worker memory cap in MiB (default 2048; raise to 4096 for bbot/nuclei-heavy tasks)
# ARTEX_WORKER_MEMORY_MIB=4096

# Opt-in tmux PTY interactive terminal inside artex-worker
# Warning: shell_send bypasses Bash-only argv rules; egress proxy & scope gate remain enforced.
# ARTEX_SANDBOX_INTERACTIVE_SHELL=1

# Optional custom worker overlay (Dockerfile.worker) auto-loaded by ./update.sh
# ARTEX_USE_CUSTOM_WORKER=1

# Optional stricter browser mode (live view + CAPTCHA/2FA take-over) instead of playwright-mcp sidecar
# ARTEX_SHARED_BROWSER=true

# Optional update banner in Web UI
# ARTEX_UPDATE_CHECK=1

# Optional OpenTelemetry traces (OTLP/HTTP port 4318)
# OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
```

### Custom Worker Image Check

`Dockerfile.worker` closes the tool-split gap by copying `nuclei`, `httpx`, `katana`, `subfinder`, `dalfox`, `/opt/nuclei-templates`, and `/opt/sqlmap` directly from the local `ghcr.io/baarai/artex:0.7.2` image (zero extra download) and installing `ripgrep`, `dig`, `sslscan`, `dnsrecon`, `wafw00f`, `whatweb`, `gobuster`, and `arjun` from Debian `bookworm`:

```bash
# Default build (~1.14 GB)
docker build -t artex-worker-kali:0.7.2 -f artex-docker/Dockerfile.worker artex-docker

# With audited origin-IP exposure tools (zano-cfleak, cloudrip, cloakquest3r, origin-ip-bypass)
docker build --build-arg INSTALL_ORIGIN_IP_TOOLS=1 -t artex-worker-kali:0.7.2 -f artex-docker/Dockerfile.worker artex-docker

# Optional full bbot parity (+~565 MB, includes isolated Python 3.12 runtime)
docker build --build-arg INCLUDE_BBOT=1 -t artex-worker-kali:0.7.2 -f artex-docker/Dockerfile.worker artex-docker

# Verify under real read-only UID 10001 sandbox posture
docker run --rm --read-only --tmpfs /tmp --tmpfs /home/exec -e HOME=/home/exec -u 10001:10001 \
  --entrypoint artex-toolcheck artex-worker-kali:0.7.2
```

For verified extra binaries (`dnsx`, `gau`, `gitleaks`, `feroxbuster`, `testssl.sh`), pass `INSTALL_EXTRA_TOOLS=1` together with pinned release URLs and verified `SHA256` checksums (fails closed if a checksum is missing or mismatches).

> **Note on `EGRESS_MODE=unset/off` log warning:** The optional upstream `docker-compose.egress.yml` overlay is not bundled in this GHCR distribution. Per-task `artex-egress-proxy` containers still run under `ARTEX_SANDBOX=required` to enforce task scope and chain HTTP/HTTPS traffic through `:8788`.

### Multi-LLM Worker Rotation

In **System → LLM**, configure two or more profiles, set concurrent workers to at least `2` in **System → Settings**, leave the Worker agent model set to follow the task, and enable **Enable multi-LLM worker rotation** in the task LLM chain so parallel intents distribute across providers with failover.

### Optional Sidecars

- **ScopeSentry Scan Node (`--profile scan`):** Run `docker compose -f docker-compose.yml --profile scan up -d` inside `scopesentry-docker/` (capped at `1024m` RAM with log rotation).
- **Ghidra Static Analysis:** Set `ARTEX_GHIDRA_URL` (and optional `ARTEX_GHIDRA_API_KEY`) in `artex-docker/.env` (forwarded by `docker-compose.local.yml`).

## URLs & Files

- **ARTEX Web UI:** http://localhost:8787
- **ScopeSentry Web UI:** http://localhost:8082
- **Recording Proxy:** `http://127.0.0.1:8788`
- **Browser MCP (internal only):** `http://playwright-mcp:8931/mcp`
- **ScopeSentry MCP (internal only):** `http://scope-sentry:8082/mcp`
- **Config:** `.env` (recreate with `up -d` after changes; keep `chmod 600 .env`)
- **Persistent data:** `./data/` (task workspaces, transcripts, traffic blobs), `./keys/` (`jwt.key`, `secret.key`), and Docker volume `pgdata` (PostgreSQL)

## Auto-Start on Boot & Both Stacks Together

Docker is enabled on boot (`systemctl is-enabled docker` = `enabled`) and all services use `restart: unless-stopped`, so **both ARTEX and ScopeSentry start automatically** when you power on your host (wait ~15–30 seconds after login).

If you previously stopped them manually with `down`, start **ARTEX first** (because ScopeSentry attaches to `artex-docker_default`):

```bash
# Start both ARTEX + ScopeSentry
cd /home/willygailo/artex-0.7.2-linux-arm64/artex-docker
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml up -d
cd /home/willygailo/artex-0.7.2-linux-arm64/scopesentry-docker
docker compose -f docker-compose.yml up -d

# Stop both (ScopeSentry first, then ARTEX)
cd /home/willygailo/artex-0.7.2-linux-arm64/scopesentry-docker
docker compose -f docker-compose.yml down
cd /home/willygailo/artex-0.7.2-linux-arm64/artex-docker
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml -f docker-compose.local.yml down

# Quick status check for all containers
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

## Backup Reminder

Always back up `./keys/` together with your PostgreSQL database dump — `keys/secret.key` is required to decrypt stored LLM API keys and secrets. `./update.sh backup` archives Postgres, `./keys/`, and ScopeSentry MongoDB (when running) and verifies archive integrity automatically.
