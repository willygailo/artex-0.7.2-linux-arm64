---
name: iac-cloud-posture
description: "Authorized static Infrastructure-as-Code (Terraform, CloudFormation, Bicep, Ansible) audit for public ingress, encryption, IAM least privilege, and logging hygiene."
---

# IaC & Cloud Posture Audit

Use this skill on **authorized** IaC repositories and configuration templates inside the task workspace.

## Tool Availability Check
```sh
for c in checkov trivy hadolint conftest yq jq; do
  command -v "$c" >/dev/null 2>&1 && echo "[OK] $c" || echo "[MISSING] $c"
done
```

## Workflow
1. Run `checkov -d . --framework terraform,cloudformation,bicep,ansible` or `trivy config --format json .` when installed; also run optional `hadolint Dockerfile*`, `conftest test` (OPA policies), and `yq` queries for structured YAML checks. Fall back cleanly to structured manual review via `rg`.
2. Review key cloud posture controls:
   - Network ingress (`0.0.0.0/0` / `::/0` on SSH/RDP/DB/management ports).
   - Storage & DB encryption-at-rest, TLS enforcement, public access blocks, backups, and versioning.
   - IAM wildcard actions/resources (`*`) and overly permissive trust policies.
   - Audit logging (CloudTrail/Activity Logs/VPC Flow Logs) and hardcoded secret placeholders.
3. Redact any sensitive values and provide exact `file:line` references plus least-privilege IaC fixes.
