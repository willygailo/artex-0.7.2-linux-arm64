---
name: waf-cdn-hygiene
description: "Authorized WAF/CDN posture, TLS edge configuration, cache-control hygiene, and rate-limit baseline review."
---

# WAF & CDN Posture Hygiene

Use this skill strictly within authorized scope to evaluate edge protection effectiveness without attempting disruptive bypass floods.

## Workflow
1. Fingerprint edge/CDN/WAF posture (`wafw00f`, `cdncheck`, DNS CNAMEs, response headers).
2. Check cache-control hygiene (`Cache-Control`, `Pragma`, `Vary`, `Age`) on sensitive or authenticated endpoints using harmless authorized requests.
3. Verify TLS edge versions, HSTS enforcement, and certificate chain validity (`openssl`, `tlsx`, `testssl.sh` when available).
4. Confirm security headers propagate consistently across both apex and subdomain hosts.
5. Document actionable hardening recommendations (origin lockdown, strict cache policies for auth routes, HSTS preload readiness, consistent WAF policy coverage).
