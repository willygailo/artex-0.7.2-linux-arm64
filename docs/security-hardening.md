# ARTEX Linux Docker Security Hardening & Operations Runbook

This runbook documents the hardened **Linux + Docker Compose** baseline (no VMs required) and the remaining consolidation items pending team confirmation.

## 1. Network Segmentation

| Network | `internal` | Purpose | Attached Services |
| :--- | :---: | :--- | :--- |
| `artex-edge-net` | `false` | App-to-app & loopback-bound HTTP entrypoints | `artex`, `playwright-mcp`, `scope-sentry` |
| `artex-db-net` | `true` | Zero-egress PostgreSQL data plane | `postgres`, `artex` |
| `scopesentry-data-net` | `true` | Zero-egress MongoDB/Redis data plane | `scopesentry-mongodb`, `scopesentry-redis`, `scope-sentry`, `scopesentry-scan` |
| `artex-lab-internal` | `true` | Isolated local test target (optional `lab` profile) | `artex-lab-target` (and `artex` only with `docker-compose.lab.yml`) |

> **Note:** If `scopesentry-scan` requires outbound network reachability in your environment, attach a dedicated egress bridge network explicitly rather than removing `internal: true` from `scopesentry-data-net`.

## 2. Container Runtime Controls

- `artex` runs as non-root `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 512`, and writable `tmpfs` mounts for `/tmp` and `/home/artex`.
- `playwright-mcp` runs as non-root `10002:10002`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and `pids_limit: 512`.
- `scopesentry-redis` feeds `requirepass` over stdin so passwords never appear in `/proc/*/cmdline` or `docker inspect` argv, and its healthcheck uses `REDISCLI_AUTH`.
- `REQUIRE_TOOL_SHA256=1` and `ARTEX_STRICT_SECURITY=1` fail closed by default.
- Official DB images (`postgres:16-alpine`, `mongo:7.0.28`, `redis:7.0.11`) are pinned by verified `@sha256` digest. Pin `SCOPESENTRY_IMAGE`, `SCOPESENTRY_SCAN_IMAGE`, `LAB_TARGET_IMAGE`, and `PLAYWRIGHT_MCP_SPEC` in `.env` before production rollouts.

## 3. Host Bind-Mount Permissions (`UID/GID 10001`)

Check bind-mount ownership without modifying anything:

```bash
bash ./scripts/fix-permissions.sh
```

If `./data/keys` or `./data/artex` is owned by `root:root`, take a backup first, stop the stack, and align ownership:

```bash
bash ./scripts/backup.sh
docker compose down
sudo chown -R 10001:10001 ./data/artex ./data/keys
sudo chmod 700 ./data/keys
docker compose up -d
```

## 4. PostgreSQL TLS Upgrade Path

By default `ARTEX_PG_SSLMODE=disable` is kept strictly inside the `internal: true` `artex-db-net`. To enable TLS (`verify-full`):
1. Provision a local CA cert, server cert/key (with SAN `postgres`), and mount them read-only into `postgres` and `artex`.
2. Enable `ssl=on`, `ssl_cert_file`, `ssl_key_file`, and `ssl_ca_file` on PostgreSQL.
3. Set `ARTEX_PG_SSLMODE=verify-full` in `.env` and restart.

## 5. Backups & Integrity Verification

```bash
bash ./scripts/backup.sh
bash ./scripts/backup.sh --verify ./backups/artex-<timestamp>
```

## 6. Pending Consolidation (Awaiting Confirmation)

These items were intentionally preserved untouched until confirmed unused:
- Legacy Compose directories: `artex-docker/`, `scopesentry-docker/`, `source-artex/docker-compose.dev.yml`, `source-artex/docker-compose.bench.yml`.
- Large local files: `W-skills.zip` (116 MB) and `.docker-staging/` (861 MB).
- Duplicate directories: root `web/public/` vs `source-artex/web/public/` and root `skills/` vs `source-artex/skills/`.
- Phase 2 Go modularization: splitting `source-artex/db/` (108 files) and `source-artex/server/` (113 files) into domain sub-packages under `internal/`.
