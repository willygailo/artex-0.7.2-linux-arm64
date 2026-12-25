# Authorized Assessment & Human Approval Workflow (`KB-GOV-001`)

## Summary
Core operating gate for every ARTEX task: verify written authorization, keep actions inside explicit `ScopeGuard`/`task_roe` allowlists, pause for human approval on sensitive checks, and redact secrets everywhere.

## When to Consult
- Wave 0 before dispatching any active reconnaissance or verification intent.
- Whenever a discovered host, subdomain, API, or bucket might fall outside scope.
- Before any check that could touch stateful endpoints, elevated rate limits, or production data.

## Standards
- NIST SP 800-115 (Technical Guide to Information Security Testing)
- PTES Pre-Engagement & Rules of Engagement
- OWASP Testing Guide Scoping Principles

## Checklist / Signals
- Confirm `task_roe` fields are set (`client`, `auth_ref`, `approver`, `profile`, `expires_at`).
- Verify exact in-scope hosts, IPs, bounded CIDRs (`/24` IPv4 / `/64` IPv6 max), and exclusions.
- Confirm recording proxy `:8788` is enabled for HTTP/HTTPS traffic binding.
- Classify out-of-scope discoveries strictly as `third_party_intel` — never probe or promote them.
- Verify `ARTEX_NOISE_PROFILE`, turn budgets, and `ARTEX_REDACT_SECRETS=1` are active.

## Safe Verification Approach
- Start passive-first (DNS, certificates, headers, archived URLs, provided manifests/source).
- Use read-only, non-destructive requests with explicit rate limits and control baselines.
- Never run DoS/stress tests, brute-force/credential stuffing, data exfiltration, persistence, or destructive writes.

## Human Approval Trigger
- Pause and route through `intercept` approval (or ask the operator) before:
  - Any state-changing HTTP method (`POST`/`PUT`/`PATCH`/`DELETE`) on production endpoints.
  - Any active template/fuzzing pass beyond conservative rate limits.
  - Any verification requiring operator-provided test accounts or RoE updates.
- Under `ARTEX_STRICT_RBAC=1`, the RoE approver must differ from the requesting actor.

## Remediation & Detection
- Record clean negative checks alongside findings so coverage is auditable.
- Review immutable `roe_audit_log` entries via `/system/users` or `GET /api/roe/audit` and rotate/revoke via `POST /api/tasks/{id}/roe/revoke` as soon as engagement ends.
