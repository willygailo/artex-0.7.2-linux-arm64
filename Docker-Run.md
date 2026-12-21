# ARTEX Docker Run Guide (Quick Reference)

Run **all** commands below from the repo root:

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64
```

## Quick URLs

| Service | Address |
| :--- | :--- |
| **ARTEX Web UI** | http://127.0.0.1:8787 |
| **Recording MITM Proxy** | `http://127.0.0.1:8788` |
| **ScopeSentry Web UI** | http://127.0.0.1:8082 |
| **Playwright MCP (internal)** | `http://playwright-mcp:8931/mcp` |
| **ScopeSentry MCP (internal)** | `http://scope-sentry:8082/mcp` |

---

## 1. Turn ON (Start)

Starts **all 6 containers** (`artex`, `artex-postgres`, `artex-playwright-mcp`, `scope-sentry`, `scopesentry-mongodb`, `scopesentry-redis`) when `COMPOSE_PROFILES=browser,scopesentry` is set in `.env`:

```bash
# Start everything
docker compose up -d
```

Start only one part:

```bash
# ARTEX core only
docker compose up -d postgres artex

# Playwright Browser MCP only
docker compose --profile browser up -d playwright-mcp

# ScopeSentry + MCP only
docker compose --profile scopesentry up -d scopesentry-mongodb scopesentry-redis scope-sentry

# Optional ScopeSentry active scan worker
docker compose --profile scan up -d scopesentry-scan
```

---

## 2. Turn OFF (Stop)

> Safe to run: keeps all databases, `./data/artex/`, `./data/keys/jwt.key`, and `./data/scopesentry/`. Do **not** add `-v` unless you want to delete the Postgres volume.

```bash
# Stop everything (all 6 containers)
docker compose --profile browser --profile scopesentry --profile scan down
```

Stop only one part:

```bash
docker compose stop artex
docker compose stop playwright-mcp
docker compose stop scope-sentry scopesentry-redis scopesentry-mongodb
```

---

## 3. Restart

```bash
docker compose restart artex
docker compose restart playwright-mcp
docker compose restart scope-sentry
```

*(After editing `.env`, run `docker compose up -d` instead of `restart` so new env vars load.)*

---

## 4. Check If Everything Is Healthy

### Check all 6 containers (must show `(healthy)`)

```bash
docker compose --profile browser --profile scopesentry ps
```

### Check Web UIs

```bash
curl -sS -o /dev/null -w "ARTEX UI :8787       -> HTTP %{http_code}\n" http://127.0.0.1:8787/
curl -sS -o /dev/null -w "ScopeSentry UI :8082 -> HTTP %{http_code}\n" http://127.0.0.1:8082/
```

Expected: **`HTTP 200`** for both (or `302` redirect to login).

### Check non-root UID, persistent `jwt.key`, tools & skills

```bash
docker exec artex id                       # expect uid=10001(artex)
docker exec artex ls -lh /app/keys/jwt.key # persistent JWT signing key
docker exec artex artex-toolcheck          # expect 43 [OK] tools, 23 skills
```

### Check both MCP servers from inside `artex`

```bash
# Reachability (expect: playwright-mcp -> 400, scope-sentry -> 401 without X-API-Key)
docker exec artex curl -sS -o /dev/null -w "playwright-mcp -> HTTP %{http_code}\n" --max-time 3 http://playwright-mcp:8931/mcp
docker exec artex curl -sS -o /dev/null -w "scope-sentry   -> HTTP %{http_code}\n" --max-time 3 http://scope-sentry:8082/mcp

# Live Playwright MCP handshake test
docker exec artex curl -sS --max-time 5 -X POST http://playwright-mcp:8931/mcp \
  -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"artex-check","version":"1.0"}}}'
```

Also open **http://127.0.0.1:8787/system/mcp/** and confirm both **`ScopeSentry`** and **`browser`** are toggled **ON** with agent **Visibility** checked.

### Quick automated health check

```bash
./scripts/ops.sh doctor
```

---

## 5. View Logs

```bash
docker compose logs -f --tail=50 artex
docker compose logs -f --tail=50 playwright-mcp
docker compose logs -f --tail=50 scope-sentry
docker compose logs -f --tail=50 postgres
```

Press **`Ctrl+C`** to exit log view (containers keep running).

---

## 6. Rebuild & Validate (After Code Changes)

```bash
# Rebuild binary & image (add --with-frontend if Next.js UI changed)
./scripts/stage-tools.sh --binary-only
docker compose build artex
docker compose up -d artex

# Validate scripts, 23 skills YAML, doc links, git hygiene & Compose configs
./scripts/validate.sh
```

---

## 7. Backup

```bash
./scripts/ops.sh backup
```

Saves verified gzip/tar backups of `artex-postgres`, `./data/keys/` (`jwt.key`), and ScopeSentry MongoDB (when running) under `./backups/`.

---

## 8. Key `.env` Settings Reference

Keep `.env` restricted (`chmod 600 .env`). Run `docker compose up -d` after changing values:

| Variable | Value / Default | What It Does |
| :--- | :--- | :--- |
| `COMPOSE_PROFILES` | `browser,scopesentry` | Services started by `docker compose up -d` (blank in `.env.example` for core-only first boot) |
| `ARTEX_VERSION` | `0.3.15-unified` | Image tag for the unified ARTEX container |
| `ARTEX_NOISE_PROFILE` | `off` | Worker pacing: `off` \| `quiet` \| `balanced` \| `aggressive` |
| `ARTEX_TARGET_USER_AGENT` | *(empty)* | Custom HTTP User-Agent directive for workers |
| `ARTEX_TASK_BUDGET_TURNS` | `0` | Fallback max turns for `planner` / `mainagent` (`0` = unlimited) |
| `ARTEX_INTENT_BUDGET_TURNS` | `0` | Fallback max turns for `worker` (`0` = unlimited) |
| `ARTEX_UNTRUSTED_BOUNDARY` | `1` | Prompt-injection boundary framing for external tool outputs |
| `ARTEX_FAILLOOP_REPEAT` | `3` | Identical-error threshold before loop-guard pivot hint |
| `ARTEX_ANTIPOLL_REPEAT` | `3` | Identical-poll threshold for external/read tools (`0` disables) |
| `ARTEX_ANTIPOLL_EXTRA_TOOLS` | *(empty)* | Extra tool names/prefixes (e.g., `foo_*`) for anti-poll |
| `ARTEX_LLM_RESPONSE_HEADER_TIMEOUT` | `5m` | Max wait for LLM HTTP response headers |
| `ARTEX_LLM_STREAM_IDLE_TIMEOUT` | `3m` | Max idle gap between SSE stream chunks |
| `INSTALL_ORIGIN_IP_TOOLS` | `0` | Set `1` to add optional origin-IP repos on rebuild |
| `INCLUDE_BBOT` | `0` | Set `1` to install optional `bbot` venv on rebuild |

---

> **First-time setup?** See [W-Instalition.md](W-Instalition.md).  
> **Assessment prompt (`#27` all-in-one):** See [prompt.md](prompt.md).  
> *(Legacy prebuilt `v0.7.2` GHCR files remain archived in `artex-docker/` and `scopesentry-docker/` — not used by the unified stack above.)*
