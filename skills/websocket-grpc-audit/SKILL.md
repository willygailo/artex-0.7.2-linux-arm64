---
name: websocket-grpc-audit
description: "Authorized security hygiene review for WebSocket endpoints (Origin/CSWSH, TLS, per-message authz) and gRPC services (reflection, TLS, metadata auth)."
---

# WebSocket & gRPC Security Hygiene

Use this skill strictly against **in-scope** WebSocket (`ws://` / `wss://`) and gRPC endpoints.

## Tool Availability Check
```sh
for c in websocat grpcurl openssl curl; do
  command -v "$c" >/dev/null 2>&1 && echo "[OK] $c" || echo "[MISSING] $c"
done
```

## Workflow
1. **WebSocket checks** (non-destructive):
   - Check TLS enforcement (`wss://` vs plaintext `ws://`).
   - Send a benign handshake with a harmless external `Origin:` header to check for missing origin validation / Cross-Site WebSocket Hijacking (CSWSH) exposure.
   - Verify whether sensitive channels require authentication on upgrade and per message (using authorized test accounts only).
2. **gRPC checks** (non-destructive):
   - Check whether plaintext gRPC is exposed vs. TLS/mTLS (`openssl` / `grpcurl -plaintext ... list` only if explicitly authorized).
   - Flag unauthenticated server reflection exposing internal service schemas and verify metadata authz on read-only health/list calls.
3. Redact all tokens/cookies in evidence and document actionable fixes with `cwe_id` and `owasp_category`.
