# ARTEX Install & Setup

## 1. Install (One Copy-Paste Command)

```bash
# 1) Clone repo (safe to run from outside or inside the repo folder)
if [ "$(basename "$PWD")" != "artex-0.7.2-linux-arm64" ]; then
  [ -d artex-0.7.2-linux-arm64 ] || git clone https://github.com/willygailo/artex-0.7.2-linux-arm64.git
  cd artex-0.7.2-linux-arm64
fi

# 2) Create .env with random passwords (chmod 600)
if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s|^COMPOSE_PROFILES=.*|COMPOSE_PROFILES=browser,scopesentry|" .env
  sed -i "s|^INSTALL_ORIGIN_IP_TOOLS=.*|INSTALL_ORIGIN_IP_TOOLS=1|" .env
  sed -i "s|^INCLUDE_BBOT=.*|INCLUDE_BBOT=1|" .env
  sed -i "s|^INSTALL_SKILL_TOOLS=.*|INSTALL_SKILL_TOOLS=1|" .env
  sed -i "s|^INSTALL_DEVSECOPS_TOOLS=.*|INSTALL_DEVSECOPS_TOOLS=1|" .env
  sed -i "s|^INSTALL_CLOUD_IAC_TOOLS=.*|INSTALL_CLOUD_IAC_TOOLS=1|" .env
  sed -i "s|CHANGE_ME_STRONG_RANDOM_PASSWORD|$(openssl rand -hex 24)|" .env
  sed -i "s|CHANGE_ME_STRONG_MONGO_PASSWORD|$(openssl rand -hex 24)|" .env
  sed -i "s|CHANGE_ME_STRONG_REDIS_PASSWORD|$(openssl rand -hex 24)|" .env
  grep -q '^ARTEX_REDACT_SECRETS=' .env || echo 'ARTEX_REDACT_SECRETS=1' >> .env
  chmod 600 .env
fi

# 3) Create persistent data folders (UID 10001)
docker run --rm -v "$PWD/data:/data" postgres:16-alpine sh -c \
  'mkdir -p /data/artex/traffic /data/artex/sessions /data/artex/transcripts \
            /data/keys /data/scopesentry/files /data/scopesentry/images \
            /data/scopesentry/uploads /data/scopesentry/mongodb /data/scopesentry/redis && \
   chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'

# 4) Stage Go binary + embedded UI (only if missing)
if [ ! -x .docker-staging/artex ]; then
  ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only
fi

# 5) Build ARTEX image with all 59 tools and start all 6 containers
INSTALL_ORIGIN_IP_TOOLS=1 INCLUDE_BBOT=1 INSTALL_SKILL_TOOLS=1 INSTALL_DEVSECOPS_TOOLS=1 INSTALL_CLOUD_IAC_TOOLS=1 docker compose build artex
docker compose --profile browser --profile scopesentry up -d

# 6) Wait for ARTEX healthy, then configure both MCP servers to HTTP + internal URLs
until [ "$(docker inspect --format '{{.State.Health.Status}}' artex 2>/dev/null)" = "healthy" ]; do sleep 2; done
docker exec artex-postgres psql -U artex -d artex -c "
UPDATE mcp_servers SET transport='http', command=NULL, args='[]'::jsonb, url='http://playwright-mcp:8931/mcp', enabled=true WHERE name='browser';
UPDATE mcp_servers SET transport='http', url='http://scope-sentry:8082/mcp', enabled=true WHERE name='ScopeSentry';
SELECT id, name, transport, url, enabled FROM mcp_servers ORDER BY id;
"

# 7) Print ScopeSentry generated admin login + Plugin Key
docker logs scope-sentry 2>&1 | grep -E "User/Password:|Plugin Key:" || true

# 8) Verify setup
./scripts/ops.sh doctor && ./scripts/swarm-smoke.sh
```

## 2. Setup (Browser)

1. **ARTEX Admin & LLM (`http://127.0.0.1:8787/`):**
   - Create your admin password.
   - Go to **System → LLM** → add profile (Format, Base URL, Model, API key) → **Test Connection** → set as default.

2. **ScopeSentry Login & API Key (`http://127.0.0.1:8082/`):**
   - Log in with username **`ScopeSentry`** and the generated password printed in Step 7 above.
   - Change the password, then generate an API key (**`ssk_...`**).

3. **MCP Servers (`http://127.0.0.1:8787/system/mcp`):**
   - **`browser`** (`http://playwright-mcp:8931/mcp`, `HTTP` + `ON`): click **Refresh / Discover tools** → check **Visibility**: `Worker`, `Browser Worker`, `Auto`, `Pentest`, `Retester`.
   - **`ScopeSentry`** (`http://scope-sentry:8082/mcp`, `HTTP` + `ON`): paste `ssk_...` into header **`X-API-Key`** → **Save** → click **Refresh / Discover tools** → check **Visibility**: `Planner`, `Worker`, `ASM/OSINT Worker`, `Auto`, `Pentest`.
