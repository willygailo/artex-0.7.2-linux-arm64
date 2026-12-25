# OWASP WSTG Non-Destructive Web Baseline Checklist (`KB-WEB-001`)

## Summary
Baseline web application assessment checklist focused on transport security, browser headers, cookie/session controls, CORS/CSP, cache hygiene, and safe discovery — strictly non-destructive and proxy-routed (`:8788`).

## When to Consult
- Web hosts, SPAs, or CMS stacks are in scope (`webapp_worker`, `cms_worker`, `browser_worker`, `web-tls-headers`, `web-content-discovery`).

## Standards
- OWASP WSTG (v4.2) & OWASP Top 10
- MDN Web Security Guidelines

## Checklist / Signals
- **Transport & redirects:** Permanent `301`/`308` HTTP→HTTPS redirect; `Strict-Transport-Security` (`max-age=31536000; includeSubDomains`).
- **Browser security headers:** Restrictive `Content-Security-Policy` (flag broad `unsafe-inline`/`unsafe-eval`/`*` or Report-Only-only), `X-Content-Type-Options: nosniff`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, `COOP`/`COEP`/`CORP`.
- **Cookies & session:** `Secure`, `HttpOnly`, `SameSite=Lax|Strict`, minimal `Domain`/`Path`, session rotation on login, revocation on logout.
- **CORS:** Check single benign `Origin: https://untrusted.example` header — flag arbitrary origin reflection paired with `Access-Control-Allow-Credentials: true`.
- **Cache & metadata:** Sensitive/auth endpoints return `Cache-Control: no-store`. Check `robots.txt`, `sitemap.xml`, `/.well-known/security.txt`, and banner minimization (`Server`, `X-Powered-By`).
- **Content & CMS discovery:** Passive archived URLs (`gau`/`waybackurls`) first; calibrated, rate-limited `ffuf` (`-ac -rate`) ingested via `ingest_scan_output`.

## Safe Verification Approach
- Keep `HTTP_PROXY`/`HTTPS_PROXY` (`:8788`) enabled so findings bind cleanly to captured exchanges.
- Exclude logout, reset, delete, webhook, and state-changing routes during discovery.
- Group minor header hardenings into one clean hygiene finding rather than spamming duplicates.
- Do not dump `/actuator/heapdump`, `.env` secret values, or user PII — confirm minimal harmless metadata only.

## Human Approval Trigger
- Pause before running active wordlist fuzzing if program policy restricts scanners, or before testing authenticated UI/state-changing flows with operator accounts.

## Remediation & Detection
- Enforce security headers centrally at the reverse proxy (`reverse-proxy-edge.yaml`), enable WAF anomaly logging, and monitor unusual 404/discovery request rates.
