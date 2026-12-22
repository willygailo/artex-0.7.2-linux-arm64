---
name: remediation-tracking
description: "Patch availability verification, distro backport checks, pinned dependency upgrades, hardening snippets, mitigations, compensating controls, CVE retesting, and regression verification."
---

# Remediation Management, Controls & Retesting

Use this skill post-verification (`remediation_worker`, `purple_team_worker`, `retester`) to turn confirmed findings into tracked, verified fixes.

## Workflow
1. **Patch Availability & Backport Check**: Confirm `fixed_version`, vendor advisory URL, and whether a distro backport exists (`backported` / `not_backported` / `upstream_only`).
2. **Primary Remediation**: Recommend exact pinned upgrade versions (`requirements.txt`, `package-lock.json`, `pom.xml`, `composer.lock`, `go.mod`, base image digest) and ready-to-apply `hardening_snippet` configs.
3. **Interim Mitigation & Compensating Controls**: When immediate patching is blocked (or zero-day), document WAF rules, ACL/firewall restrictions, feature-flag disables, or least-privilege isolation in `compensating_controls`.
4. **Update Tracking Record**: Persist owner, ticket reference, `target_version`, `patch_url`, `mitigation_steps`, `compensating_controls`, and `state` (`open` → `in_progress` → `mitigated` → `patched` → `verified`) via `update_remediation`.
5. **CVE Retest & Regression Verification**:
   - Re-verify using safe `poc_retest_cmd`, refreshed SBOM diff (`GET /api/sbom/diff`), or rescan (`trivy`/`osv-scanner`/`nuclei`).
   - Record regression checks in `regression_notes` before closing a finding as `fixed`/`verified`.
   - Never delete original evidence or prior proof hashes.
