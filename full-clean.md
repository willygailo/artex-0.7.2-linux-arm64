# ARTEX Full Clean (Delete All)

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile browser --profile scopesentry --profile scan --profile lab down -v --rmi local && { docker network rm artex-net scopesentry-internal artex-lab-internal 2>/dev/null || true; } && docker image prune -f && docker run --rm -v /home/willygailo/artex-0.7.2-linux-arm64/data:/target postgres:16-alpine sh -c 'rm -rf /target/artex/* /target/keys/* /target/scopesentry/* && mkdir -p /target/artex/traffic /target/artex/sessions /target/artex/transcripts /target/keys /target/scopesentry/files /target/scopesentry/images /target/scopesentry/uploads /target/scopesentry/mongodb /target/scopesentry/redis && chown -R 10001:10001 /target/artex /target/keys && chmod 700 /target/keys'
```
