# Security Policy

## Authorized Use Only

ARTEX Unified is intended strictly for **authorized, non-destructive security
assessments** on systems you own or have explicit written permission to test.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

1. Use **GitHub Security Advisories** (**Security → Report a vulnerability**) on
   `willygailo/artex-0.7.2-linux-arm64` (preferred), or contact the maintainer
   privately via [MAINTAINER.md](MAINTAINER.md).
2. Include clear reproduction steps, affected component/version, impact, and
   redacted logs only — **never include `.env`, API keys, `jwt.key`, or real
   target credentials/data**.

## Scope & Hardening Notes

- Core security boundaries include `ScopeGuard`, `task_roe`, `intercept`,
  `ARTEX_UNTRUSTED_BOUNDARY=1`, `ARTEX_REDACT_SECRETS=1`, persistent JWT
  revocation, optional `ARTEX_STRICT_RBAC=1`, and single-use SSE tickets.
- For deployment hardening guidance, see
  [docs/security-hardening.md](docs/security-hardening.md).
- For upstream ARTEX vulnerabilities, see
  [BaaRai/ARTEX SECURITY.md](https://github.com/BaaRai/ARTEX/blob/main/SECURITY.md).
