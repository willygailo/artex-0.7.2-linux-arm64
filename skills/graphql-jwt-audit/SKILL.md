---
name: graphql-jwt-audit
description: "Authorized security hygiene review for GraphQL APIs (introspection, depth/rate controls, authorization) and JWT configuration (algorithm, expiration, issuer/audience, claims)."
---

# GraphQL & JWT Security Hygiene

Use this skill strictly against **in-scope** APIs and tokens observed during authorized testing.

## Workflow
1. **GraphQL posture checks** (non-destructive):
   - Check whether introspection is enabled on authorized endpoints.
   - Review query depth/alias/batching limits without sending DoS payloads.
   - Verify object-level and field-level authorization using authorized test accounts only.
2. **JWT configuration review** (local decode only—never crack secrets or forge tokens against production):
   - Inspect header `alg`, `kid`, `jku`/`x5u` hygiene (flag `none` or overly permissive configurations if verified).
   - Inspect payload claims (`exp`, `iat`, `nbf`, `iss`, `aud`, overly broad scopes, or sensitive PII/secrets embedded in readable payloads).
   - Redact full JWT strings in findings (`eyJhbGciOi…[REDACTED_JWT]…XXXX`).
3. Report confirmed weaknesses with reproducible minimal evidence and concrete remediation guidance.
