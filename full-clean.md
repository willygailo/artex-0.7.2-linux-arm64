# ARTEX Full Clean (Delete All)

Leaves other Docker projects, `.env`, source code, `skills/`, and `wordlists/` untouched.

## 1. Full Clean (Containers, Volumes, Networks, Local Images & `./data/`)

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile browser --profile scopesentry --profile scan --profile lab down -v --rmi local && { docker network rm artex-net scopesentry-internal artex-lab-internal 2>/dev/null || true; } && docker image prune -f && docker run --rm -v /home/willygailo/artex-0.7.2-linux-arm64/data:/target postgres:16-alpine sh -c 'rm -rf /target/artex/* /target/keys/* /target/scopesentry/* && mkdir -p /target/artex/traffic /target/artex/sessions /target/artex/transcripts /target/keys /target/scopesentry/files /target/scopesentry/images /target/scopesentry/uploads /target/scopesentry/mongodb /target/scopesentry/redis && chown -R 10001:10001 /target/artex /target/keys && chmod 700 /target/keys'
```

## 2. Deep Clean (Optional: Pulled ScopeSentry Images + Build Cache)

> Removes cached Docker build layers (next `artex` build will re-download optional tool packs).

```bash
docker rmi autumn27/scopesentry:latest autumn27/scopesentry-scan:latest 2>/dev/null || true
docker builder prune -f
```

## 3. Verify Clean

```bash
docker ps -a --filter "name=artex" --filter "name=scope"
docker images | grep -iE "artex|scopesentry|REPOSITORY"
docker volume ls | grep -iE "artex|scope|DRIVER"
docker network ls | grep -iE "artex|scope|NAME"
```

## 4. Fresh Rebuild (When Ready)

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile browser --profile scopesentry up -d --build
```
