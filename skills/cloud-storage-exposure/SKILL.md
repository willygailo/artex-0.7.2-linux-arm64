---
name: cloud-storage-exposure
description: "Authorized audit of cloud object storage (S3, GCS, Azure Blob) ACLs, public listing/read hygiene, and misconfiguration remediation within approved scope."
---

# Cloud Storage Exposure Hygiene

Use this skill only for **explicitly authorized** cloud storage endpoints and buckets listed inside the task scope.

## Workflow
1. Identify referenced storage hosts/URLs from in-scope HTTP responses, JS bundles, DNS CNAMEs, and asset records (`list_assets`).
2. Perform **read-only, non-destructive** posture checks (`curl -sSI`, HEAD requests, unauthenticated listing check limited to verifying exposure—do **not** bulk-download or exfiltrate private objects).
3. Record exact bucket/container endpoint, observed exposure type (public listing, readable object, CORS policy, missing encryption/HTTPS enforcement), and minimal proof snippet.
4. Mask any sensitive keys or personal data in evidence and `report_finding`.
5. Provide concrete remediation: disable public access blocks, enforce least-privilege IAM/RBAC, enable logging/versioning, and rotate any exposed credentials.
