# OWASP API Top 10, OAuth 2.0/OIDC/SAML & JWT Hygiene (`KB-API-001`)

## Summary
Authorized checklist for REST, GraphQL, WebSocket, gRPC, and SSO/identity endpoints covering object/function authorization, token hygiene, and protocol security without brute-forcing or destructive actions.

## When to Consult
- API specs, SPA API calls, GraphQL endpoints, WebSocket/gRPC services, or OAuth/OIDC/SAML flows are in scope (`auth_sso_worker`, `webapp_worker`, `realtime_api_worker`).

## Standards
- OWASP API Security Top 10 (2023)
- OAuth 2.0 Security BCP (RFC 9700), OIDC Core, RFC 7519 (JWT)

## Checklist / Signals
- **API1 (BOLA) & API5 (BFLA):** Verify server-side ownership and role checks on resource IDs and admin actions using strictly operator-provided test accounts A/B.
- **API3 (Property-level authz):** Check whether responses leak excessive PII/internal fields or mutation payloads allow mass assignment of role/owner/status fields.
- **API4 (Unrestricted consumption):** Check pagination caps, payload size limits, rate-limit headers (`429`), and GraphQL query depth/complexity controls.
- **OAuth 2.0 / OIDC:** Strict exact `redirect_uri` matching, PKCE (`S256`) enforced, `state` & `nonce` validation, short-lived access tokens, refresh token rotation, and `iss`/`aud`/`exp` validation.
- **JWT hygiene:** Reject `alg=none`, prevent HS/RS algorithm confusion, verify `exp`/`nbf`/`iss`/`aud`, require persistent revocation/`token_version`, and keep JWTs out of URL query strings (prefer single-use short-lived SSE tickets).
- **WebSocket / gRPC:** TLS required, benign `Origin` check against CSWSH, authz enforced per message/RPC, introspection/reflection disabled in production unless intended.

## Safe Verification Approach
- Use read-only `GET`/benign requests and dedicated non-production or operator-supplied A/B test accounts only.
- Never brute-force JWT secrets (`jwt_tool -C -d`), spray passwords, or modify real customer records.
- Redact tokens/cookies/JWT claims (`eyJhbGciOi…[REDACTED_JWT]…XXXX`) in all facts and findings.

## Human Approval Trigger
- Require explicit operator approval and test accounts before any cross-account BOLA/BFLA check or token revocation/state mutation test.

## Remediation & Detection
- Enforce centralized deny-by-default authz middleware, strict DTO schemas (reject unknown fields), per-route rate limits, and audit logs for 401/403 spikes and token revocations.
