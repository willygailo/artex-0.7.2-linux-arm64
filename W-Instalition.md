# ARTEX Unified — Copy-Paste Setup & MCP Guide (`0.3.15-unified`)

One clean guide to install **all 6 Docker containers** (`artex`, `artex-postgres`, `artex-playwright-mcp`, `scope-sentry`, `scopesentry-mongodb`, `scopesentry-redis`), **36 skills**, **15 Swarm specialist workers**, **54 tools** (`43` core + `11` optional), and **both HTTP MCP servers** (`browser` + `ScopeSentry`).

> **Prerequisites:** Docker Engine `24+`, Docker Compose v2, `openssl`, ~8 GB free disk, 8 GB RAM recommended. *(Only Go `1.26` / Node are needed if rebuilding `.docker-staging/artex` locally; for online/CI compilation from scratch, use [`source-artex/Dockerfile.from-source`](source-artex/Dockerfile.from-source).)*

---

## 1. One-Shot Copy-Paste Install (Terminal)

Paste this **single block** to set up `.env`, data directories (`UID 10001`), build `artex` with all 3 optional tool packs, start all 6 containers, pre-configure both MCP URLs in PostgreSQL, print the ScopeSentry login, and run health checks:

```bash
# 1) Clone repo (skip if you are already inside the repo folder)
git clone https://github.com/willygailo/artex-0.7.2-linux-arm64.git
cd artex-0.7.2-linux-arm64

# 2) Create .env with strong random passwords (never commits secrets; chmod 600)
if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s|^COMPOSE_PROFILES=.*|COMPOSE_PROFILES=browser,scopesentry|" .env
  sed -i "s|CHANGE_ME_STRONG_RANDOM_PASSWORD|$(openssl rand -hex 24)|" .env
  sed -i "s|CHANGE_ME_STRONG_MONGO_PASSWORD|$(openssl rand -hex 24)|" .env
  sed -i "s|CHANGE_ME_STRONG_REDIS_PASSWORD|$(openssl rand -hex 24)|" .env
  grep -q '^ARTEX_REDACT_SECRETS=' .env || echo 'ARTEX_REDACT_SECRETS=1' >> .env
  chmod 600 .env
fi

# 3) Create persistent writable folders owned by non-root UID 10001
docker run --rm -v "$PWD/data:/data" postgres:16-alpine sh -c \
  'mkdir -p /data/artex/traffic /data/artex/sessions /data/artex/transcripts \
            /data/keys /data/scopesentry/files /data/scopesentry/images \
            /data/scopesentry/uploads /data/scopesentry/mongodb /data/scopesentry/redis && \
   chown -R 10001:10001 /data/artex /data/keys && chmod 700 /data/keys'

# 4) Stage Go binary + embedded English UI (runs only if .docker-staging/artex is missing)
if [ ! -x .docker-staging/artex ]; then
  ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only
fi

# 5) Build ARTEX image with all 11 optional tools (~10–12 min online) and start all 6 containers
#    (Fast lean option — 43 core tools only, ~10s: replace line below with `docker compose build artex`)
INSTALL_SKILL_TOOLS=1 INSTALL_DEVSECOPS_TOOLS=1 INSTALL_CLOUD_IAC_TOOLS=1 docker compose build artex
docker compose up -d

# 6) Wait for Postgres & ARTEX, then pre-configure BOTH MCP servers to HTTP + internal URLs
echo "Waiting for ARTEX and Postgres to become healthy..."
until [ "$(docker inspect --format '{{.State.Health.Status}}' artex 2>/dev/null)" = "healthy" ]; do sleep 2; done

docker exec artex-postgres psql -U artex -d artex -c "
UPDATE mcp_servers SET transport='http', command=NULL, args='[]'::jsonb, url='http://playwright-mcp:8931/mcp', enabled=true WHERE name='browser';
UPDATE mcp_servers SET transport='http', url='http://scope-sentry:8082/mcp', enabled=true WHERE name='ScopeSentry';
SELECT id, name, transport, url, enabled FROM mcp_servers ORDER BY id;
"

# 7) Verify both MCP endpoints from inside artex
docker exec artex curl -sS --max-time 5 -X POST http://playwright-mcp:8931/mcp \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"artex-check","version":"1.0"}}}'
echo ""
docker exec artex curl -sS -o /dev/null -w "scope-sentry -> HTTP %{http_code}\n" --max-time 3 http://scope-sentry:8082/mcp

# 8) Print ScopeSentry generated admin login + Plugin Key (SAVE THESE!)
docker logs scope-sentry 2>&1 | grep -E "User/Password:|Plugin Key:" || true

# 9) Full smoke test & doctor (expect 6/6 healthy, 36 skills, 15/15 Swarm agents, 54 [OK] tools)
./scripts/swarm-smoke.sh
./scripts/ops.sh doctor
```

> **Note:** On fresh `.env`, `INSTALL_ORIGIN_IP_TOOLS=0` and `INCLUDE_BBOT=0` stay off by default so builds stay reliable (native tools like `subfinder`, `dnsx`, `dig`, `openssl`, `httpx` cover fallback automatically).  
> **Optional build versions verified in `source-artex/Dockerfile`:** `gitleaks 8.24.2`, `trufflehog 3.88.14`, `feroxbuster 2.11.0`, `testssl.sh v3.2.5` (`/opt/testssl.sh`), `trivy 0.77.0`, `syft 1.20.0`, `semgrep 1.190.0`, `checkov 3.4.15`, `osv-scanner 1.9.2`, `grpcurl v1.9.2`, `websocat 1.14.0` (`websocat_max` on `arm64`).

---

## 2. Final Setup in Browser (LLM + MCP)

1. **ARTEX Admin & LLM (`http://127.0.0.1:8787/`):**
   - Create your admin password on first run.
   - Open **System → LLM** → add a profile (e.g., Format `openai`, Base URL, Model, API key) → **Test Connection** → set as default.
   - *(Setting `.env` alone configures the fallback engine env, not a selectable UI profile.)*

2. **ScopeSentry Login & API Key (`http://127.0.0.1:8082/`):**
   - Log in with username **`ScopeSentry`** and the **generated password** printed by Step 8 above *(after a fresh wipe, ignore old autofilled passwords; if you see `token signature is invalid`, press **`Ctrl+Shift+R`** or open Incognito)*.
   - Change the password, then generate an API key (**`ssk_...`**).

3. **Activate Both MCP Servers (`http://127.0.0.1:8787/system/mcp`):**
   - **`browser`** (`http://playwright-mcp:8931/mcp`, already `HTTP` + `ON`):
     - Click **Refresh / Discover tools**
     - Check **Visibility** for: `Worker`, `Browser Worker`, `Auto`, `Pentest`, `Retester`
   - **`ScopeSentry`** (`http://scope-sentry:8082/mcp`, already `HTTP` + `ON`):
     - Paste your `ssk_...` into header **`X-API-Key`** → click **Save**
     - Click **Refresh / Discover tools**
     - Check **Visibility** for: `Planner`, `Worker`, `ASM/OSINT Worker`, `Auto`, `Pentest`

   *(Optional quick DB check that Visibility saved cleanly:)*
   ```bash
   docker exec artex-postgres psql -U artex -d artex -c "SELECT count(*) AS visibility_rows FROM agent_visibility;"
   ```

4. **Run Your First Authorized Swarm Assessment:**
   - Check **System → Agents** to see all **15 Swarm specialist workers** (underscored keys: `recon_worker`, `service_worker`, `nuclei_worker`, `webapp_worker`, `secrets_worker`, `verifier_worker`, `cms_worker`, `sast_worker`, `browser_worker`, `cloud_worker`, `osint_scope_worker`, `auth_sso_worker`, `iac_k8s_worker`, `realtime_api_worker`, `purple_team_worker`).
   - Open **New Task** → pick a **Methodology Playbook**, or copy [Prompt.md](Prompt.md) and replace `{'URL/IP/DOMAIN'}` with your **authorized target**.
   - For contracted **`.gov` / `.edu`** targets, fill **Task Detail → Overview → Authorization & RoE** (`Client`, `Ref`, `Approver`, `Valid Until`, Profile) and add exact host/IP/URL or bounded CIDR (`/24+` IPv4, `/64+` IPv6) allowlist rules.
   - Generate proof-backed reports anytime via **`Generate Report`** (live snapshot), **`Stop & Report`** (pauses & saves interim snapshot), or **Task Detail → Report** (`HTML / Print-PDF`, `Markdown`, `Evidence ZIP` with SHA-256 `PROOF_MANIFEST.txt`, `SARIF 2.1.0`, `JSON`, `CSV`).

---

## 3. Optional Sidecars

```bash
# Isolated local lab target (zero internet egress -> http://artex-lab-target/)
docker compose -f docker-compose.yml -f docker-compose.lab.yml --profile lab up -d

# Active ScopeSentry scan worker node (needed only for launching new ScopeSentry scans)
docker compose --profile scan up -d scopesentry-scan
```

---

## 4. Common Gotchas & Quick Fixes

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `ScopeSentry` login fails after fresh wipe | Stale autofilled password or old cookie (`token signature is invalid`) | Run `docker logs scope-sentry 2>&1 \| grep -E "User/Password:\|Plugin Key:"`; press `Ctrl+Shift+R` or open Incognito |
| `browser` shows `No tools found yet` | Left on `STDIO` (`npx`) or empty URL | Re-run Step 6 SQL block in Section 1, then click **Refresh / Discover tools** |
| `ScopeSentry` MCP returns `401` | Missing/invalid `X-API-Key` | Generate `ssk_...` at `http://127.0.0.1:8082/` and paste into `X-API-Key` |
| Agents cannot see MCP tools | `agent_visibility` checkboxes unchecked (`0` rows) | Tick **Visibility** toggles on both cards in `http://127.0.0.1:8787/system/mcp` |
| `System → LLM` empty despite `.env` key | `llm_profiles` table has 0 rows | Add a profile in **System → LLM** and set it as default |
| `permission denied` on `/app/data` or `/app/keys` | Host dir owned by `root` instead of `UID 10001` | Re-run Step 3 (`chown -R 10001:10001 /data/artex /data/keys`) |
| `npm ci` fails with `ECONNRESET` | Heavy parallel downloads on slow internet | Use `ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only` |
| `.gov` / `.edu` blocked on contracted task | Missing active RoE or exact allowlist rule | Fill **Authorization & RoE** card + exact/bounded CIDR allow rule |
| Need a clean wipe / teardown | Want fresh Docker state without touching other projects | Follow [full-clean.md](full-clean.md) |

---

## Related Guides

- **Daily commands, logs, rebuild & `.env` reference:** [Docker-Run.md](Docker-Run.md)
- **Full ARTEX-only delete/clean reset guide:** [full-clean.md](full-clean.md)
- **One-shot autonomous Swarm prompt:** [Prompt.md](Prompt.md)
- **Maintainer / architecture notes:** [MAINTAINER.md](MAINTAINER.md)
