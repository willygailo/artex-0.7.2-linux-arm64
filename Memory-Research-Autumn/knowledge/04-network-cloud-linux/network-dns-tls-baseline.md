# Network Service, DNS Auth, TLS & Edge Isolation Baseline (`KB-NET-001`)

## Summary
Unprivileged, rate-limited authorized reconnaissance and posture review for external DNS, network services, TLS transport, CDN/WAF edges, and datastore exposure.

## When to Consult
- Wave 1–2 network, DNS, TLS, and cloud-edge discovery (`service_worker`, `cloud_worker`, `recon_worker`, `dns-audit`, `network-service-recon`).

## Standards
- CIS Benchmarks, NIST SP 800-53 (SC-7, SC-8)
- RFC 7208 (SPF), RFC 7489 (DMARC), RFC 8659 (CAA), RFC 8461 (MTA-STS)

## Checklist / Signals
- **DNS hygiene:** Authoritative NS redundancy, DNSSEC validation, CAA records, strict `SPF` + `DMARC` (`p=reject`/`quarantine`), DKIM selector checks, `MTA-STS`, read-only `AXFR` test, and dangling CNAME takeover risk.
- **Port & service inventory:** Unprivileged `nmap -sT -sV -Pn` (safe NSE scripts only — never `-O` without `CAP_NET_RAW`, never flood scans). Flag exposed DB/cache/admin services (`5432`, `3306`, `6379`, `27017`, `9200`, `2375`, `9090`, `22`).
- **TLS posture:** Check `openssl s_client` / `sslscan` / optional `testssl.sh` (`--fast`) / `sslyze` — flag SSLv3/TLS 1.0/1.1, weak/CBC-SHA1/non-PFS ciphers, expiry `<30d`, SAN mismatch, untrusted chains.
- **WAF / CDN / Origin:** Confirm origin accepts ingress only from CDN/WAF ranges or mTLS (passive-first review — no blind third-party ASN scans).
- **Cloud storage:** Read-only ACL/listing checks strictly on in-scope buckets/containers referenced by target assets.

## Safe Verification Approach
- Save structured output (`nmap -oX`, `httpx -jsonl`, `subfinder -jsonl`, `dnsx -jsonl`) relative to intent CWD and ingest via `ingest_scan_output`.
- Label direct TLS/DNS socket checks clearly with timestamp, target IP, and resolver provenance (they do not pass through HTTP `:8788`).

## Human Approval Trigger
- Pause before scanning broad CIDRs, increasing scan rate beyond conservative limits, or touching production origin IPs bypassing a CDN.

## Remediation & Detection
- Isolate databases onto `internal: true`/private subnets, enforce TLS 1.2/1.3, enable DNSSEC/CAA/DMARC, and alert on unexpected newly exposed listening ports (`AssetGroup` drift).
