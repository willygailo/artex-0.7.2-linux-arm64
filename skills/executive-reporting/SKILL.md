---
name: executive-reporting
description: "Produce executive-ready and developer-ready English vulnerability and Final CVE Assessment Reports with CVSS v3.1 & v4.0, EPSS, CISA KEV, Autumn Risk Scores, OWASP/CWE mapping, redacted evidence, and prioritized remediation."
---

# Executive, Technical & Final CVE Assessment Reporting

Use this skill when compiling findings or generating final `final` / `cve_final` reports in ARTEX.

## Structure
1. **Executive Summary**: Scope/authorization (RoE), overall risk posture & Hardening Score (10 domains), Autumn Risk `P0–P4` distribution, CISA KEV & SLA overdue counts, zero-day/unpatched alerts, top 3 immediate priorities.
2. **CVSS & Autumn Risk Matrix**: Side-by-side comparison of CVSS v3.1, CVSS v4.0, EPSS probability/percentile, CISA KEV status, and composite Autumn Risk Score (`0–100`).
3. **Ecosystem & SBOM Breakdown**: Component and CVE counts across Container, Linux, Android, Windows, Web Server, Database, Network Device, Firmware, Python, Node.js, Java, PHP, and Go.
4. **Per-Finding Technical Details**: CVE/CWE/CPE/OWASP/ATT&CK, affected vs. fixed version, proof grade + SHA-256 `proof_hash`, redacted evidence, root cause, hardening snippet, and retest command.
5. **Remediation Roadmap & Disposition Appendix**: `0–48h (KEV)` / `0–7d (P0)` / `7–14d (P1)` / `14–30d (P2)` / `30–90d (P3)`, compensating controls, regression status, duplicate CVE & false-positive disposition appendix.
6. Attribute generation accurately: `ARTEX — Developer: Willy Gailo`.
