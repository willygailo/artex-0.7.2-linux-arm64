# Contributing to ARTEX Unified

Thank you for helping improve **ARTEX Unified (`0.3.15-unified`)**.

## Authorized & Defensive Scope

- All contributions must support **authorized, non-destructive security assessment**, hardening, detection engineering, or platform reliability.
- Do **not** submit C2/RAT implants, EDR evasion tooling, exploit payloads, credential-stuffing/brute-force helpers, or changes that bypass `ScopeGuard`, `task_roe`, `intercept`, secret redaction, or prompt-injection framing.
- Never commit secrets, `.env`, `keys/`, `data/`, `backups/`, or real target artifacts.

## Getting Started

1. Fork the repository and create a feature branch from `main`.
2. Verify your Git author email matches a verified email on your GitHub account so your commits appear on the [Contributors graph](https://github.com/willygailo/artex-0.7.2-linux-arm64/graphs/contributors):
   ```bash
   git config user.name "your-github-username"
   git config user.email "your-verified-email@example.com"
   ```
3. Make focused, minimal changes following existing conventions.

## Verification Checklist

Run these checks before opening a pull request:

```bash
# Repo validation (scripts, skills YAML, policy packs, SHA-256 pins, Compose overlays, go vet)
bash ./scripts/validate.sh

# Go unit tests with race detector
cd source-artex && go test -race ./agent/... ./brain/... ./config/... ./cveintel/... ./db/... ./evidence/... ./guard/... ./hardening/... ./ingest/... ./intercept/... ./notify/... ./report/... ./server/... ./surface/... ./traffic/... ./cmd/artex/...

# Frontend typecheck
cd source-artex/web && npx tsc --noEmit
```

## Pull Request Notes

- Summarize what changed and why.
- Include test results (and note any Docker-only checks you ran or could not run).
- License: contributions are accepted under **AGPL-3.0**.
