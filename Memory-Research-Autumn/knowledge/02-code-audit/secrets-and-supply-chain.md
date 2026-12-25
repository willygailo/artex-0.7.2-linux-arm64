# Redacted Secrets Hygiene, SBOM & CI/CD Supply-Chain Review (`KB-CODE-002`)

## Summary
Authorized workflow for auditing exposed secrets (strictly offline & redacted), generating/diffing CycloneDX/SPDX SBOMs, and hardening CI/CD pipelines and container builds.

## When to Consult
- JS bundles, `.map` files, configs, lockfiles, Dockerfiles, or `.github/workflows/*.yml` are in scope (`secrets_worker`, `sast_worker`, `iac_k8s_worker`).

## Standards
- OWASP CI/CD Top 10, SLSA Framework, CycloneDX / SPDX
- OpenSSF Scorecard & CWE-798 / CWE-1357

## Checklist / Signals
- **Secrets hygiene:** Run `gitleaks --redact` or `trufflehog --no-verification` (or redacted `rg` fallback). Look for cloud keys, LLM keys, JWT signing secrets, DB URIs, private keys, and `.env`/`.git` exposures.
- **SBOM & Dependencies:** Generate CycloneDX via `syft`, ingest with `sbom_ingest`, compare scans with `sbom_diff`, and screen via `osv-scanner`, `trivy fs`, `grype`, `govulncheck`, `pip-audit`, `npm audit`, or `composer audit`.
- **CI/CD pipeline risks:** Mutable action tags (`@v4`/`@main` instead of 40-char commit SHA), broad `permissions:` (should default `contents: read`), `pull_request_target` checking out untrusted forks with secrets, and inline `${{ github.event.* }}` / `${{ inputs.* }}` inside `run:`.
- **Container build hygiene:** Unpinned `:latest` images, missing SHA-256 download checks, `curl | sh` installers, root `USER`, and missing `.dockerignore` exclusions.

## Safe Verification Approach
- **Never** test leaked credentials against live third-party APIs or cloud accounts.
- **Never** store raw secret values in facts, findings, or logs — report masked prefix/suffix (`AKIA…XXXX`), `file:line`, scope, and rotation urgency.

## Human Approval Trigger
- Escalate immediately to the operator if a suspected active production key or signing private key is found so they can trigger emergency rotation and revocation.

## Remediation & Detection
- Move secrets to OS keychains/secret managers, enable GitHub secret scanning + push protection, pin CI actions & download archives by SHA-256, and attach signed SBOM/provenance (`cosign`) on release builds.
