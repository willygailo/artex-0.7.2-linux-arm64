# ARTEX Docker Run

## 1. Auto Run All

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile browser --profile scopesentry up -d
```

Quick access URLs (bound to `127.0.0.1` by default via `ARTEX_BIND_ADDR`):
- **ARTEX Web UI**: http://127.0.0.1:8787 (`authorized_lifecycle_v2` & 7 other playbooks via `GET /api/playbooks`)
- **ARTEX Readiness**: http://127.0.0.1:8787/readyz
- **Recording MITM Proxy**: `http://127.0.0.1:8788`
- **ScopeSentry Web UI**: http://127.0.0.1:8082

## 2. Check All Healthy & Logs

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && ./scripts/ops.sh doctor && ./scripts/swarm-smoke.sh
```

Tail ARTEX logs:

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose logs -f --tail=100 artex
```

## 3. Rebuild & Update (Preserves Volumes & Keys)

```bash
# Go backend change only (reuses existing server/webui/dist and cached tool layers):
cd /home/willygailo/artex-0.7.2-linux-arm64 && ./scripts/stage-tools.sh --binary-only && docker compose --profile browser --profile scopesentry up -d --build artex

# Go + Next.js UI change (runs full doctor + smoke via install.sh):
cd /home/willygailo/artex-0.7.2-linux-arm64 && ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only && ./scripts/install.sh --staged
```

## 4. Optional Profiles

```bash
# Isolated zero-egress lab target (http://artex-lab-target/ inside artex-lab-internal):
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile lab up -d

# Allowlist outbound egress proxy (set ARTEX_LLM_PROXY=http://egress-proxy:3128 in .env):
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile egress up -d
```

## 5. Stop All (Preserves Data & Volumes)

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile browser --profile scopesentry --profile scan --profile lab --profile egress down
```

*(To permanently wipe all containers, volumes, networks, images, and `./data/`, see [full-clean.md](full-clean.md).)*
