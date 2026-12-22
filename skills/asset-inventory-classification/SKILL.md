---
name: asset-inventory-classification
description: "Pre-engagement readiness, scope and RoE verification, WHOIS/IP/OS/software/version/CPE discovery, and asset criticality/environment/exposure classification."
---

# Pre-Engagement, Asset Inventory & Classification

Use this skill during Wave 0–1 to establish clean scope boundaries and accurate asset metadata prior to scanning and CVE scoring.

## Checklist
1. **Pre-Engagement & Authorization**: Confirm written authorization, exact in-scope domains/IPs/CIDRs/repos, exclusions, and active `task_roe` metadata (`client`, `auth_ref`, `approver`, `expires_at`, `profile`).
2. **WHOIS, Domain, DNS & IP Inventory**: Enumerate registrar metadata (defensive/passive), DNS records (A/AAAA/CNAME/MX/TXT/CAA/SPF/DMARC), ASN/CDN ownership (`asnmap`, `cdncheck`), and subdomains.
3. **Technology, Software, OS & Version Identification**: Combine `httpx-jsonl`, `whatweb`, and safe `nmap -sT -sV` (+ `-O` only when authorized and supported) to capture products, versions, OS family, and CPE 2.3 URIs using `/opt/wordlists/tech-cpe-map.json`.
4. **Asset Classification** (feeds directly into Autumn Risk Score):
   - **`exposure`**: `external` (internet-facing), `internal`, or `isolated`.
   - **`criticality`**: `critical` (auth/payments/core DB/crown jewels), `high`, `medium`, `low`.
   - **`environment`**: `prod`, `staging`, `dev`.
5. Keep all discovered entries anchored in ARTEX's dual graph (`insert_assets` / `ingest_scan_output`).
