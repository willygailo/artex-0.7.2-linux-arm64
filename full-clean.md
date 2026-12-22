# ARTEX Full Clean & Reset Guide (`full-clean.md`)

> **Safe Scope Only:** Lahat ng commands sa ibaba ay para sa **ARTEX Docker stack lang** (`artex`, `artex-postgres`, `artex-playwright-mcp`, `scope-sentry`, `scopesentry-mongodb`, `scopesentry-redis`, `scopesentry-scan`, `artex-lab-target`). **HINDI** nito gagalawin ang ibang unrelated Docker containers (`juice-shop`, `phplab`, `wp2shell-*`, `phish-lab-*`, atbp.). Huwag gumamit ng `docker system prune -a` kung ayaw mong mabura ang ibang projects.

Run all commands from the repo root:

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
```

---

## 0. Safety Check & Verified Backup (Always Do This First!)

```bash
# Check currently running containers so you know what else lives on this host
docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}'

# Save verified backups of artex-postgres, ./data/keys/jwt.key, and ScopeSentry MongoDB
./scripts/ops.sh backup

# Confirm backup archives exist under ./backups/
ls -lh backups/
```

---

## Level 1 — Safe Stop Only (Keeps ALL Data, Configs, DB & Images)

```bash
docker compose --profile browser --profile scopesentry --profile scan --profile lab down
```

- Keeps: PostgreSQL volume (`artex_pgdata`), `./data/artex/`, `./data/keys/jwt.key`, `./data/scopesentry/`, `.env`, and built images.
- Restart anytime with `docker compose up -d`.

---

## Level 2 — Clean Rebuild (Keeps DB, Keys, Tasks, LLM Profiles & Settings)

```bash
# Optional: rebuild Go binary & embedded Next.js UI first if source-artex changed
# ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only

# Rebuild unified image (add optional packs if wanted)
docker compose build artex && docker compose up -d artex
# OR with all 3 optional packs (11 extra tools):
# INSTALL_SKILL_TOOLS=1 INSTALL_DEVSECOPS_TOOLS=1 INSTALL_CLOUD_IAC_TOOLS=1 docker compose build artex && docker compose up -d artex

# Remove dangling <none> layers created by rebuild
docker image prune -f
```

---

## Level 3 — Full Fresh Wipe of ARTEX Stack Only (Deletes ALL ARTEX Data & Configs in Docker)

> **Warning:** Permanently deletes ARTEX PostgreSQL DB (tasks, findings, reports, LLM profiles, users, MCP configs), `./data/keys/jwt.key`, `./data/artex/`, `./data/scopesentry/`, local ARTEX images, volume, and networks. Run `./scripts/ops.sh backup` first!

```bash
# 1. Stop & remove ARTEX containers, networks, named volume (artex_pgdata), and local built images
docker compose --profile browser --profile scopesentry --profile scan --profile lab down -v --rmi local

# 2. Clean any leftover ARTEX-only networks (safe if already gone)
docker network rm artex-net scopesentry-internal artex-lab-internal 2>/dev/null || true

# 3. Clean dangling <none> images
docker image prune -f

# 4. Wipe runtime bind-mount dirs and recreate empty folders with proper UID 10001 ownership
docker run --rm -v "$PWD/data:/target" postgres:16-alpine \
  sh -c 'rm -rf /target/artex/* /target/keys/* /target/scopesentry/* && \
         mkdir -p /target/artex/traffic /target/artex/sessions /target/artex/transcripts \
                  /target/keys \
                  /target/scopesentry/files /target/scopesentry/images /target/scopesentry/uploads \
                  /target/scopesentry/mongodb /target/scopesentry/redis && \
         chown -R 10001:10001 /target/artex /target/keys && \
         chmod 700 /target/keys'
```

*(Optional — remove pulled sidecar base images for ARTEX only if you want a full re-download:)*

```bash
docker rmi autumn27/scopesentry:latest autumn27/scopesentry-scan:latest mongo:7.0.28 redis:7.0.11 nginx:1.27-alpine 2>/dev/null || true
```

---

## Level 4 — Optional: Reset BuildKit Cache, `.docker-staging/` & `.env`

> Only run these if you want a 100% from-scratch reset (re-downloads base layers / Go / npm / recon tools and deletes your `.env` secrets).

```bash
# Clear Docker BuildKit cache (affects cache only — never running containers or volumes)
docker builder prune -f

# Remove local staged binary/tools (rebuild later via ./scripts/stage-tools.sh)
# rm -rf .docker-staging/

# Reset .env back to template (WARNING: deletes your API keys & DB passwords!)
# cp .env.example .env && chmod 600 .env
```

---

## Verify Clean Slate

```bash
docker ps -a --format '{{.Names}}\t{{.Status}}' | grep -E 'artex|scope-sentry|scopesentry' || echo "Clean: no ARTEX containers remain"
docker volume ls --format '{{.Name}}' | grep artex || echo "Clean: no ARTEX volumes remain"
docker network ls --format '{{.Name}}' | grep -E 'artex|scopesentry' || echo "Clean: no ARTEX networks remain"
```

---

## Re-Install Cleanly

Once wiped, follow [W-Instalition.md](W-Instalition.md) from **Step 2** (or **Step 1** if you also reset `.env`).
