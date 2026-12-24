---
name: supply-chain-sbom
description: "Authorized software supply-chain, dependency CVE, container image, IaC, CycloneDX/SPDX SBOM ingestion, and ecosystem auditing using syft, trivy, osv-scanner, grype, semgrep, pip-audit, npm/composer audit, and govulncheck."
---

# Supply-Chain, SBOM & Dependency CVE Hygiene

Use this skill for authorized source repositories, container images, lockfiles, and build artifacts provided inside the task workspace.

## Tool Availability Check
```sh
for c in trivy syft osv-scanner grype semgrep govulncheck cosign pip-audit jq; do
  command -v "$c" >/dev/null 2>&1 && echo "[OK] $c" || echo "[MISSING] $c"
done
```

## Workflow
1. **Generate & Persist SBOM**: Run `syft dir:. -o cyclonedx-json=sbom.json` (or SPDX `spdx-json=sbom.spdx.json`) and ingest via `sbom_ingest(format, path)` so components populate `sbom_documents` + `asset_components`.
2. **Container & Filesystem Scanning**: Run `trivy fs --scanners vuln,misconfig,secret --format json -o trivy.json .` (or `grype sbom:sbom.json -o json > grype.json`), then ingest with `ingest_scan_output`.
3. **Ecosystem Dependency Audits**:
   - Multi-ecosystem: `osv-scanner --format json --output osv.json .` (`osv-scanner-json`)
   - Python: `pip-audit -f json -o pip-audit.json` (`pip-audit-json`)
   - Node.js: `npm audit --json > npm-audit.json` (`npm-audit-json`)
   - PHP: `composer audit --format=json > composer-audit.json` (`composer-audit-json`)
   - Go: `govulncheck -json ./... > govulncheck.json` (`govulncheck-json`)
4. **Static Analysis & Provenance Verification**: Run `semgrep --config auto --json -o semgrep.json` and ingest (`semgrep-json`). For signed OCI images/artifacts (when `cosign` is installed), verify signatures read-only (`cosign verify --certificate-identity-regexp ...`) and attestations without storing keys.
5. **Triage & SBOM Diff**: Hand discovered CVEs to `cve_intel_worker` for NVD/CVE.org/KEV/OSV/GHSA/EPSS enrichment and Autumn Risk scoring, and use `sbom_diff` to detect newly introduced or patched packages across scans. Never dump raw secrets or bulky JSON dumps into context.
