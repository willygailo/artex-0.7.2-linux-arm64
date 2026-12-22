---
name: auth-oauth-sso-audit
description: "Authorized security hygiene review of OAuth 2.0, OIDC, SAML, PKCE, session fixation, logout invalidation, and RBAC boundaries using operator-provided test accounts."
---

# OAuth 2.0, OIDC, SAML & SSO Audit

Use this skill strictly against **in-scope** authentication/federation endpoints and operator-provided test accounts.

## Workflow
1. Inventory login, SSO callback, token exchange, refresh, logout, and JWKS/OIDC discovery endpoints (`/.well-known/openid-configuration`).
2. **OAuth 2.0 / OIDC checks** (non-destructive):
   - Verify strict `redirect_uri` matching (no open wildcard or prefix bypasses).
   - Check PKCE (`code_challenge` / `S256`) enforcement on public clients.
   - Verify `state` (CSRF protection) and `nonce` (replay protection) validation.
   - Review issuer (`iss`), audience (`aud`), expiry (`exp`), and token-storage hygiene.
3. **SAML / SSO checks** (passive/config review): confirm signature validation, assertion expiry, and audience restriction via authorized responses/metadata.
4. **Session & RBAC**: test logout invalidation, session cookie rotation on login, and object/function-level authorization across authorized test accounts A and B only.
5. Mask all authorization codes, cookies, JWTs, and client secrets; attach `cwe_id`, `owasp_category`, and concrete remediation steps.
