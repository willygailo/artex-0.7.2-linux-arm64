---
name: cicd-pipeline-audit
description: "Authorized static audit of GitHub Actions, GitLab CI, and Jenkins pipeline configs for unpinned actions, excessive token permissions, secret scoping, and supply-chain risks."
---

# CI/CD Pipeline Security Audit

Use this skill on **authorized** repositories and workflow definitions inside the task workspace.

## Tool Availability Check
```sh
for c in actionlint zizmor yq rg jq; do
  command -v "$c" >/dev/null 2>&1 && echo "[OK] $c" || echo "[MISSING] $c"
done
```

## Workflow
1. Locate pipeline files (`.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`, `azure-pipelines.yml`).
2. Run optional static CI linters when installed (read-only, Tier B/C packs):
   - `actionlint` (GitHub Actions syntax, expression typing, shellcheck integration)
   - `zizmor .github/workflows` (template injection, impostor commits, excessive permissions, `pull_request_target`)
3. Audit high-risk misconfigurations (read-only static review):
   - Unpinned third-party actions/templates (recommend full commit SHA pinning).
   - Overly broad `permissions:` blocks (recommend least-privilege default `contents: read`).
   - Unsafe `pull_request_target` / untrusted branch checkout paired with secret access.
   - Shell injection via unescaped expression interpolation (`${{ github.event.* }}` inside `run:`).
   - Missing artifact checksum verification or plaintext secret echo risks.
3. Never trigger live CI jobs, push commits, or expose CI secrets. Report exact `file:line`, `cwe_id`, severity, and concrete YAML patch guidance.
