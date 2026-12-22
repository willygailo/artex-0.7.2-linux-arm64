---
name: kubernetes-container-audit
description: "Authorized read-only Kubernetes, Docker, container image, RBAC, and exposed control-plane posture audit using trivy/checkov (with manual fallback)."
---

# Kubernetes & Container Security Audit

Use this skill strictly for **in-scope** manifests, Helm charts, Dockerfiles, Compose files, images, or read-only API endpoints inside the authorized task workspace.

## Tool Availability Check
```sh
for c in trivy checkov jq; do
  command -v "$c" >/dev/null 2>&1 && echo "[OK] $c" || echo "[MISSING] $c"
done
```

## Workflow
1. For local manifests/Dockerfiles/Compose, run `trivy config --format json .` (ingest via `ingest_scan_output` if supported) or `checkov -d . --framework kubernetes,dockerfile` when installed.
2. Check container hardening: non-root `USER`, read-only rootfs, dropped Linux capabilities, `no-new-privileges`, resource limits, and pinned image tags/digests.
3. Check Kubernetes RBAC & exposure: overly broad `cluster-admin`/wildcard verbs, exposed dashboards/kubelet read-only ports (read-only metadata check only — never deploy/exec/delete cluster workloads), and secrets in plain env/ConfigMaps.
4. Mask any discovered tokens or certificates and report concrete least-privilege remediations with `cwe_id` and `remediation`.
