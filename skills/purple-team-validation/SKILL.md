---
name: purple-team-validation
description: "Post-verification enrichment mapping confirmed ARTEX findings to MITRE ATT&CK, OWASP WSTG v4.2/Top 10, CWE, CVSS v3.1 & v4.0, EPSS, CISA KEV, Autumn Risk Scores, SIEM/WAF detection rules, and compensating controls."
---

# Purple-Team Mapping & Detection Validation

Use this skill **after** findings have been independently verified by `verifier_worker` (do not run invasive probes against the target).

## Workflow
1. Fetch confirmed findings via `list_findings` and ensure `cve_batch_enrich` has populated NVD/CVE.org/KEV/OSV/GHSA/EPSS data where CVEs apply.
2. For each confirmed finding, standardize metadata:
   - `cwe_id`, `cve_ids`, `cpe_uris`, `ecosystem`
   - `owasp_category` (e.g., `A01:2021`, `API1:2023`, `WSTG-ATHZ-02`)
   - `attack_technique` (MITRE ATT&CK ID, e.g., `T1190`, `T1552`)
   - `cvss_vector` / `cvss_score` (v3.1) **and** `cvss_v4_vector` / `cvss_v4_score` (v4.0 — clearly labeled if estimated)
   - `epss_score`, `is_kev`, and **Autumn Risk Score / Tier (`P0–P4`)** via `score_autumn_risk`
3. Write practical defensive **`detection_rule`** notes (HTTP/API/auth/DNS log indicators, WAF concepts, Sigma-style detection logic) and `compensating_controls`.
4. Deliver a prioritized remediation & control-validation roadmap (`0–48h KEV`, `0–7d P0`, `7–14d P1`, `14–30d P2`, `30–90d P3`) attributed to `ARTEX — Developer: Willy Gailo`.
5. Keep all secrets, tokens, and PII strictly redacted.
