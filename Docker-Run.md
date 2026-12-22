# ARTEX Docker Run

## 1. Auto Run All

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile browser --profile scopesentry up -d
```

## 2. Check All Healthy

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && ./scripts/ops.sh doctor && ./scripts/swarm-smoke.sh
```

## 3. Stop All

```bash
cd /home/willygailo/artex-0.7.2-linux-arm64 && docker compose --profile browser --profile scopesentry --profile scan --profile lab down
```
