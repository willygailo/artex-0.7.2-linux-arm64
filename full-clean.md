# ARTEX Full Clean (Delete All)

> **Caution:** Section 1 **permanently deletes** the PostgreSQL volume (`artex_pgdata`), `./data/keys/jwt.key`, `./data/artex/`, and `./data/scopesentry/`. It leaves other Docker projects, `.env`, source code, `skills/`, `policies/`, and `wordlists/` untouched.

## 1. Full Clean (Containers, Volumes, Networks, Local Images & `./data/`)

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && \
docker compose --profile browser --profile scopesentry --profile scan --profile lab --profile egress down -v --rmi local && \
{ docker network rm artex-edge-net artex-db-net scopesentry-data-net artex-lab-internal artex-llm-net 2>/dev/null || true; } && \
docker image prune -f && \
docker run --rm -v /home/willygailo/artex-0.7.2-linux-arm64/data:/target postgres:16-alpine sh -c 'rm -rf /target/artex/* /target/keys/* /target/scopesentry/* && mkdir -p /target/artex/traffic /target/artex/sessions /target/artex/transcripts /target/keys /target/scopesentry/files /target/scopesentry/images /target/scopesentry/uploads /target/scopesentry/mongodb /target/scopesentry/redis /target/scopesentry/scan-ext /target/scopesentry/scan-plugin && chown -R 10001:10001 /target/artex /target/keys && chmod 700 /target/keys'
```

*(If you also ran optional Compose overlays, stop them first with the matching `-f` flags: `docker compose -f docker-compose.yml -f docker-compose.local-llm.yml --profile local-llm down -v`, `docker-compose.tls.yml --profile tls`, or `docker-compose.observability.yml --profile observability`.)*

## 2. Deep Clean (Optional: Pulled ScopeSentry Images + Build Cache)

> Removes cached Docker build layers (next `artex` build will re-download optional tool packs). If `.env` pins a custom tag or `@sha256` digest in `SCOPESENTRY_IMAGE` / `SCOPESENTRY_SCAN_IMAGE`, pass that exact reference to `docker rmi`.

```bash
docker rmi autumn27/scopesentry:latest autumn27/scopesentry-scan:latest 2>/dev/null || true
docker builder prune -f
```

## 3. Verify Clean

```bash
docker ps -a --filter "name=artex" --filter "name=scope"
docker images | grep -iE "artex|scopesentry|REPOSITORY"
docker volume ls | grep -iE "artex|artex_pgdata|scope|DRIVER"
docker network ls | grep -iE "artex-edge-net|artex-db-net|scopesentry-data-net|artex-lab-internal|artex-llm-net|NAME"
```

## 4. Fresh Rebuild (When Ready)

```bash
# Automatic (uses Dockerfile.from-source if .docker-staging/ is absent, sets perms, wires MCPs, runs doctor + smoke):
cd /home/willygailo/artex-0.7.2-linux-arm64 && ./scripts/install.sh

# Fast staged rebuild (only when .docker-staging/ already exists):
cd /home/willygailo/artex-0.7.2-linux-arm64 && ./scripts/stage-tools.sh --binary-only && ./scripts/install.sh --staged
```
