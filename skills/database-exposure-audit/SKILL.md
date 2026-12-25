---
name: database-exposure-audit
description: "Authorized, read-only network exposure, TLS, and hardening posture review for PostgreSQL, MySQL, Redis, MongoDB, and Elasticsearch services without dumping data, brute-forcing credentials, or running state-changing queries."
---

# database-exposure-audit: Datastore Exposure & Hardening Posture

Assess whether in-scope database or cache services are unintentionally reachable, missing TLS/encryption, or exposing sensitive banners/health endpoints — strictly non-destructive.

## Hard Gates
- **Never dump rows, keys, credentials, or PII.**
- **No brute-force, password guessing, or write/drop commands.**
- Stop after confirming minimal exposure metadata (open port, banner/version, TLS presence).

## Checklist
1. **PostgreSQL (`5432`) / MySQL (`3306`):** Check external reachability (`nmap -sT -sV -Pn -p 5432,3306 <host>`), TLS handshake support, and version banners for `cve_intel_worker` correlation. Recommend private `internal: true` subnet isolation, `ssl=on`, `scram-sha-256`, and least-privilege roles.
2. **Redis (`6379`) / MongoDB (`27017`):** Flag any internet-facing bind. Verify whether TLS and authentication are enforced via non-destructive banner/config metadata only (never read stored values).
3. **Elasticsearch / OpenSearch (`9200`):** Check whether root metadata responds over cleartext HTTP without auth. Stop immediately on unauthenticated response — do not query `_search` indices.

## Reporting
- Map findings to `policies/hardening/database-cache-hardening.yaml` and link directly to the `db` layer in `surface_exposure_links`.
