---
name: cors-csp-audit
description: "Deep authorized audit of CORS policies, Content-Security-Policy (CSP), HSTS, cookie security attributes, and browser defense-in-depth headers."
---

# CORS, CSP & Browser Security Headers Audit

Use this skill against **in-scope** HTTP(S) applications to identify misconfigured browser trust boundaries.

## Workflow
1. Inspect response headers (`curl -sSI` or `traffic_get`) for `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, and `Permissions-Policy`.
2. Evaluate `Set-Cookie` attributes (`Secure`, `HttpOnly`, `SameSite`, domain/path scoping) on session and auth cookies.
3. Verify CORS posture safely using harmless test `Origin` headers (check `Access-Control-Allow-Origin` reflection paired with `Access-Control-Allow-Credentials: true`, overly permissive wildcard policies on authenticated routes).
4. Evaluate CSP directives for overly broad sources (`unsafe-inline`, `unsafe-eval`, wildcard `script-src`, missing `object-src 'none'`).
5. Report confirmed weaknesses with exact header snippets and ready-to-apply header configurations.
