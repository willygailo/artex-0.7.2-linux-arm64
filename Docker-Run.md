# ARTEX Docker Run Guide

Run all commands below from the `artex-docker/` directory:

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64/artex-docker
```

> **Note:** Both `-f docker-compose.ghcr.yml` and `-f docker-compose.playwright.yml` are passed together so the `playwright-mcp` HTTP sidecar (`http://playwright-mcp:8931/mcp`) stays managed with the stack.

## Status & Logs

```bash
# View container status
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml ps

# Follow ARTEX logs
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml logs -f artex

# Follow runner, browser MCP sidecar, or database logs
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml logs -f artex-runner
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml logs -f playwright-mcp
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml logs -f postgres

# Show the first-run setup token (only printed before admin password is set)
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml logs artex | grep "Setup token"
```

## Start / Stop / Restart

```bash
# Stop the stack
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml down

# Start the stack
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml up -d

# Restart only the panel container (use `up -d` after editing .env)
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml restart artex
```

## Update Images (Upstream)

From the repository root, use `update.sh` (do **not** `git pull` from `BaaRai/ARTEX`):

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
./update.sh check            # compare local vs latest releases & Compose diffs
./update.sh backup           # back up Postgres DB + keys/ to ./backups/
./update.sh artex 0.7.3      # backup, bump ARTEX_IMAGE_TAG, pull (--profile build-only) & restart
./update.sh scopesentry      # pull latest ScopeSentry & restart (keeps RAM limits)
./update.sh sync-files       # diff & update upstream docker-compose.ghcr.yml / .env.example
```

Or manually after editing `ARTEX_IMAGE_TAG` in `.env`:

```bash
# --profile build-only also updates artex-worker and artex-egress-proxy
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml up -d
```

## URLs & Files

- **ARTEX Web UI:** http://localhost:8787
- **ScopeSentry Web UI:** http://localhost:8082
- **Recording Proxy:** `http://127.0.0.1:8788`
- **Browser MCP (internal only):** `http://playwright-mcp:8931/mcp`
- **ScopeSentry MCP (internal only):** `http://scope-sentry:8082/mcp`
- **Config:** `.env` (recreate with `up -d` after changes)
- **Persistent data:** `./data/` (task workspaces, transcripts, traffic blobs), `./keys/` (`jwt.key`, `secret.key`), and Docker volume `pgdata` (PostgreSQL)

## Auto-Start on Boot & Both Stacks Together

Docker is enabled on boot (`systemctl is-enabled docker` = `enabled`) and all 7 containers use `restart: unless-stopped`, so **both ARTEX and ScopeSentry start automatically** when you power on your laptop (wait ~15–30 seconds after login).

If you previously stopped them manually with `down`, start **ARTEX first** (because ScopeSentry attaches to `artex-docker_default`):

```bash
# Start both ARTEX + ScopeSentry
cd /home/willygailo/artex-0.7.2-linux-arm64/artex-docker
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml up -d
cd /home/willygailo/artex-0.7.2-linux-arm64/scopesentry-docker
docker compose -f docker-compose.yml up -d

# Stop both (ScopeSentry first, then ARTEX)
cd /home/willygailo/artex-0.7.2-linux-arm64/scopesentry-docker
docker compose -f docker-compose.yml down
cd /home/willygailo/artex-0.7.2-linux-arm64/artex-docker
docker compose -f docker-compose.ghcr.yml -f docker-compose.playwright.yml down

# Quick status check for all 7 containers
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```

## Backup Reminder

Always back up `./keys/` together with your PostgreSQL database dump — `keys/secret.key` is required to decrypt stored LLM API keys and secrets.
