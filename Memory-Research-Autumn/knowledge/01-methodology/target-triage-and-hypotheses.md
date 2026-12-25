# Target Triage, 5-Layer Hypotheses & Wave Dispatch (`KB-METH-001`)

## Summary
Structured Wave 0 planning guide: classify authorized targets, inspect hardening gaps and Brain KB, generate prioritized weakspot hypotheses across the 5 layers, and dispatch parallel specialist Swarm roles cleanly.

## When to Consult
- Wave 0 task startup or whenever significant new attack surface (APIs, subdomains, repos, K8s manifests) is discovered.

## Standards
- PTES Phases & NIST SP 800-115
- MITRE ATT&CK Defensive Tactic Mapping & OWASP WSTG

## Checklist / Signals
1. **Classify input:** `URL` / `domain` / `IP` / `CIDR` / `API spec` / `source repo`.
2. **Preflight checks:** Inspect `task_roe`, MCP health (`browser`, `ScopeSentry`), and installed tools via `artex-toolcheck`.
3. **Prioritize 5 infrastructure layers:**
   - `dns`: authoritative NS, DNSSEC, CAA, SPF/DMARC/DKIM, dangling CNAMEs.
   - `firewall`: TLS posture, WAF/CDN, origin exposure, CORS/CSP, edge headers, `/metrics` blocking.
   - `db`: exposed DB/cache ports, encryption/TLS, backup/ACL posture (read-only audit).
   - `process`: API authz, frameworks/CMS, CVEs, runtime privileges, Linux/SSH CIS controls.
   - `files`: exposed configs/manifests, source maps, SBOM/lockfiles, IaC/CI pipelines, redacted secrets.
4. **Hypothesis lifecycle:** Seed via `record_hypotheses`, link intents, transition via `update_hypothesis_status` (`brainstormed -> dispatched -> verified | refuted | deferred`).

## Safe Verification Approach
- Execute Wave 1 passive/inventory discovery before Wave 2–4 targeted checks.
- Dispatch specialized underscore roles (`recon_worker`, `service_worker`, `cloud_worker`, `iac_k8s_worker`, `webapp_worker`, `cms_worker`, `auth_sso_worker`, `realtime_api_worker`, `browser_worker`, `nuclei_worker`, `secrets_worker`, `sast_worker`, `cve_intel_worker`, `verifier_worker`, `purple_team_worker`, `remediation_worker`).

## Human Approval Trigger
- Confirm scope and `task_roe` before expanding from passive recon to active scanning, or when switching target noise profile (`quiet` → `balanced`).

## Remediation & Detection
- Group findings by `AssetGroup` (root domain, company, `/24` IPv4 or `/64` IPv6 subnet) via `GET /api/tasks/{id}/surface` to prioritize choke points cleanly.
