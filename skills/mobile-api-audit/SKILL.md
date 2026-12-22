---
name: mobile-api-audit
description: "Authorized defensive review of mobile application backend APIs and static APK/IPA manifest/configuration hygiene (no tampering, evasion, or malware techniques)."
---

# Mobile Backend API & Static Config Audit

Use this skill strictly for **authorized** mobile artifacts and backend APIs in scope.

## Workflow
1. **Backend API review**: inspect discovered mobile API base URLs, versioning, auth token expiry/rotation, rate limiting, and object-level access controls using authorized test accounts only.
2. **Static manifest/config hygiene** (if an artifact is provided locally):
   - Review exported Android components/permissions (`AndroidManifest.xml`), cleartext traffic allowances (`usesCleartextTraffic`), debuggable flags, and insecure WebView defaults.
   - Review iOS App Transport Security (`NSAllowsArbitraryLoads`) and overly broad entitlements (`Info.plist`).
   - Flag hardcoded API endpoints/keys with **mandatory redaction** (do not test leaked keys against third-party live services).
3. Produce clear remediation steps mapped to OWASP MASVS/API Top 10 and CWE identifiers.
