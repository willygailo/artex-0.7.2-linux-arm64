---
name: detection-telemetry-audit
description: Defensive SIEM/EDR telemetry coverage review, Sigma/WAF detection rule QA, and security audit-trail verification for authorized engagements.
---

# Detection & Telemetry Audit (Defensive Purple-Team Skill)

Use this skill in **Wave 6 (Purple-Team)** as the strictly defensive replacement for offensive evasion workflows. Never attempt to disable, unhook, patch, or evade endpoint/network security controls.

## Objectives

1. **Log-Source Coverage Check:** Verify authentication, privileged access, API gateway, DNS, WAF, TLS termination, container runtime, and database audit logs are emitted centrally with synchronized UTC timestamps.
2. **Detection Rule Drafting & QA:** For each verified finding, draft practical Sigma, KQL, Splunk SPL, or WAF correlation guidance (`detection_rule`) targeting the root vulnerability pattern rather than brittle IOC strings.
3. **Alert Hygiene & Triage:** Flag missing request correlation IDs, unlogged 401/403 bursts, unredacted credentials in logs, and blind spots where anomalous state changes produce no alert.
4. **Validation Checklist:** Define safe, benign synthetic telemetry checks (using test accounts only) so defenders can verify alert delivery, severity routing, and retention SLAs.

## Guardrails

- Strictly read-only and defensive.
- Mask any sample tokens, cookies, API keys, or PII in example logs (`ARTEX_REDACT_SECRETS=1`).
- Never store or execute offensive evasion/bypass code.
