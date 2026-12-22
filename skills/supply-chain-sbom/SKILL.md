---
name: supply-chain-sbom
description: "Authorized software supply-chain, dependency CVE, container image, IaC, and SBOM hygiene audit using trivy, syft, and semgrep (when installed)."
---

# Supply-Chain & SBOM Hygiene

Use this skill for authorized source repositories, container images, lockfiles, and build artifacts provided inside the task workspace.

## Tool Availability Check
```sh
for c in trivy syft semgrep jq; do
  command -v "$c" >/dev/null 2>&1 && echo "[OK] $c" || echo "[MISSING] $c"
done
```

## Workflow
1. Generate or inspect an SBOM (`syft dir:. -o cyclonedx-json=sbom.json`) when reviewing local source/artifacts.
2. Run offline vulnerability/misconfig scanning (`trivy fs --scanners vuln,misconfig,secret --format json .`).
3. Run static analysis on authorized source directories (`semgrep --config auto --json`).
4. Triage findings carefully—prioritize reachable **Critical/High** CVEs and exposed secrets, avoid dumping raw secret values, and recommend pinned patched versions.
