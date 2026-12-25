# Defensive White-Box Code Review & Source-to-Sink Patterns (`KB-CODE-001`)

## Summary
High-signal defensive static code-review patterns for authorized repositories. Trace untrusted input (sources) through validation/sanitization to sensitive operations (sinks) and recommend minimal fixes — never generate exploit payloads.

## When to Consult
- Authorized source code, Git diffs, PRs, or decompiled artifacts are in scope (`sast_worker`, `codeaudit`, `gsc-sast`, `patch-diff`).

## Standards
- OWASP ASVS v4/v5 & OWASP Cheat Sheet Series
- MITRE CWE Top 25

## Checklist / Signals
- **SQL / NoSQL Injection (`CWE-89` / `CWE-943`):** String concatenation or format strings in SQL/filter queries instead of parameterized statements / bound placeholders.
- **XSS & Unsafe HTML (`CWE-79`):** Raw HTML sinks (`dangerouslySetInnerHTML`, `innerHTML`, `v-html`, unescaped templates) without strict DOM sanitization / contextual encoding.
- **Command Injection (`CWE-78`):** Shell wrappers (`sh -c`, `os.system`, `exec` with interpolated user strings) instead of argument-array exec without shell interpretation.
- **Path Traversal & Symlink Escape (`CWE-22` / `CWE-59`):** User filenames joined directly without `filepath.Clean`, prefix confinement, `O_NOFOLLOW`, or `EvalSymlinks` validation.
- **SSRF (`CWE-918`):** Server-side HTTP fetches accepting arbitrary URLs without scheme allowlist (`http`/`https`), DNS rebind checks, and blocking loopback/RFC1918/metadata CIDRs.
- **Deserialization & Prototype Pollution (`CWE-502` / `CWE-1321`):** Unsafe YAML/pickle/binary deserializers or recursive object merges without key allowlists.
- **Auth & Broken Access Control (`CWE-862` / `CWE-863` / `CWE-306`):** Missing server-side ownership/tenant/role middleware on mutation routes or trusting client-supplied IDs/roles.
- **Hardcoded Secrets & Weak Crypto (`CWE-798` / `CWE-327` / `CWE-330`):** Committed API keys, weak hashes (`MD5`/`SHA1`) for passwords, predictable RNG (`math/rand`) for tokens/nonces.

## Safe Verification Approach
- Combine automated SAST (`semgrep --json`, `gsc-sast`, `govulncheck`) with manual data-flow tracing from handler entry to sink.
- Record exact `file:line`, CWE ID, reachability precondition, and minimal unit-testable fix recommendation (no destructive PoC execution).

## Human Approval Trigger
- Ask the operator before cloning large repos, running sandboxed PoC verifiers, or touching production source trees. Never pass `seccomp=unconfined` / `apparmor=unconfined` on shared hosts.

## Remediation & Detection
- Prefer parameterized queries, strict allowlists, framework auto-escaping, `crypto/rand`, constant-time comparisons, and negative regression unit tests in CI.
