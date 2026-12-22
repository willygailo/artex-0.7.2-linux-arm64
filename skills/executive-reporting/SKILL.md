---
name: executive-reporting
description: "Produce executive-ready and developer-ready English vulnerability reports with CVSS v3.1 context, OWASP Top 10/CWE mapping, redacted evidence, and prioritized remediation."
---

# Executive & Technical Reporting

Use this skill when compiling findings or writing final vulnerability reports for authorized ARTEX engagements.

## Structure
1. **Executive Summary**: Scope/authorization context, overall risk posture, finding counts (`Critical` / `High` / `Medium` / `Low`), top 3 immediate priorities.
2. **Per-Finding Details**:
   - Clear title, severity, CWE / OWASP Top 10 category, CVSS v3.1 vector estimate (clearly labeled if estimated).
   - Affected assets/URLs/parameters.
   - Reproducible, non-destructive verification steps.
   - **Redacted evidence** (never include raw secrets, passwords, private keys, or full JWTs).
   - Root cause and concrete, implementable remediation steps with verification checklist.
3. **Remediation Roadmap**: Immediate (0–7 days), Short-term (7–30 days), Long-term architectural improvements.
4. Always attribute report generation accurately (`ARTEX — Developer: Willy Gailo`).
