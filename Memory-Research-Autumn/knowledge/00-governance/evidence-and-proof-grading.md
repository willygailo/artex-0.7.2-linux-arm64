# Evidence Binding, Fact vs Finding & Proof Grading (`KB-GOV-002`)

## Summary
ARTEX separates exploratory leads (**facts**) from confirmed vulnerabilities (**findings**). Never report a scanner alert as confirmed without reproducible, minimal, redacted proof bound to captured evidence.

## When to Consult
- Before calling `report_finding`, `verify_finding`, `bind_finding_traffic`, or `prove_goal`.
- When triaging duplicate scanner hits, suspected false positives, or non-HTTP findings.

## Standards
- `finding-evidence` skill contract & `docs/vulnerability-traffic-evidence.md`
- Bugcrowd VRT & CVSS v3.1/v4.0 severity discipline

## Checklist / Signals
- **`record_fact`:** Exploration notes, negative results, hypotheses, fingerprints, `third_party_intel`.
- **`report_finding`:** Confirmed, in-scope, reproducible issues with measured impact only.
- **Verbatim quotes:** `evidence_quotes` must match bound `:8788` `proof`/`verification` responses verbatim.
- **Redaction:** Mask keys, cookies, JWTs, auth headers, DB URIs, and PII before persisting.
- **Proof Quality tiers:**
  - `strong`: Confirmed + server-verified bound traffic proof (or complete non-HTTP reproducible proof).
  - `moderate`: Unverified traffic proof or partial corroboration (capped until `verifier_worker` reproduces).
  - `weak`: Refuted, `false_positive`, or speculative lead (routed to Unverified Appendix).

## Safe Verification Approach
- Re-run minimal baseline vs proof comparison using a non-destructive read-only control.
- Pass the current `evidence_version` when updating finding reports to avoid `ErrEvidenceConflict`.
- Always populate `poc_steps`, sanitized `poc_command`, `poc_baseline`, redacted `poc_observed`, `hardening_snippet`, and `poc_retest_cmd`.

## Human Approval Trigger
- Request operator review before closing a `critical`/`high` finding as `fixed` or `false_positive`, or when retest proof is `inconclusive`.

## Remediation & Detection
- Preserve original evidence alongside retest records (`reproduced` / `fixed` / `inconclusive`).
- Export immutable report snapshots (`bundle_sha256` + `X-Artex-Snapshot-SHA256`) and SARIF `partialFingerprints` for regression tracking.
