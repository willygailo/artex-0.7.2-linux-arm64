---
name: purple-team-validation
description: "Post-verification enrichment mapping confirmed ARTEX findings to MITRE ATT&CK, OWASP WSTG v4.2/Top 10, CWE, CVSS v3.1 estimates, SIEM/WAF detection rules, and control checklists."
---

# Purple-Team Mapping & Detection Validation

Use this skill **after** findings have been independently verified by `verifier_worker` (do not run invasive probes against the target).

## Workflow
1. Fetch confirmed findings via `list_findings`.
2. For each confirmed finding, standardize metadata:
   - `cwe_id` (e.g., `CWE-639`, `CWE-79`, `CWE-287`)
   - `owasp_category` (e.g., `A01:2021`, `API1:2023`, `WSTG-ATHZ-02`)
   - `attack_technique` (relevant MITRE ATT&CK ID, e.g., `T1190`, `T1552`)
   - `cvss_vector` / `cvss_score` (clearly note if estimated)
3. Write practical defensive **`detection_rule`** notes: HTTP/API/auth/DNS log indicators, WAF rule concepts, or Sigma-style detection logic enabling SOC teams to catch exploitation attempts.
4. Provide a prioritized remediation & control-validation roadmap (`0–7 days`, `7–30 days`, `30–90 days`) attributed to `ARTEX — Developer: Willy Gailo`.
5. Keep all secrets, tokens, and PII strictly redacted.
