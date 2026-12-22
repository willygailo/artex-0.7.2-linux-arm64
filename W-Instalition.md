

---

## 2. Optional `.env` Flags

| Variable | Default | Purpose |
| :--- | :---: | :--- |
| `ARTEX_UNTRUSTED_BOUNDARY` | `1` | Frames external tool outputs as untrusted data (keep `1`) |
| `ARTEX_REDACT_SECRETS` | `1` | Masks keys, tokens, cookies & JWTs in reports/notifications (keep `1`) |
| `ARTEX_CVE_INTEL_ONLINE` | `1` | Live cached CVE lookups (NVD, CVE.org, KEV, OSV, GHSA, EPSS); `0` = offline cache/import only |
| `INSTALL_CVE_TOOLS` | `0` | Set `1` before rebuild to add optional `grype` + `pip-audit` |
| `NVD_API_KEY` | *(empty)* | Optional: higher NVD API v2.0 rate limit |
| `GITHUB_TOKEN` | *(empty)* | Optional: higher GitHub Advisory API rate limit |

---

## 3. Browser Setup (4 Short Steps)

1. **ARTEX Admin & LLM** — open http://127.0.0.1:8787/
   - Create your admin password.
   - Go to **System → LLM** → add profile (Format, Base URL, Model, API key) → **Test Connection** → set as default.

2. **ScopeSentry Login & API Key** — open http://127.0.0.1:8082/
   - Log in with username **`ScopeSentry`** and the password printed in Step 3.
   - Change the password, then generate an API key (**`ssk_...`**).

3. **Connect MCP Servers** — open http://127.0.0.1:8787/system/mcp
   - **`browser`** (`http://playwright-mcp:8931/mcp`, `HTTP` + `ON`): click **Refresh / Discover tools** → enable visibility for `Worker`, `Browser Worker`, `Auto`, `Pentest`, `Retester`.
   - **`ScopeSentry`** (`http://scope-sentry:8082/mcp`, `HTTP` + `ON`): paste `ssk_...` in header **`X-API-Key`** → **Save** → click **Refresh / Discover tools** → enable visibility for `Planner`, `Worker`, `ASM/OSINT Worker`, `Auto`, `Pentest`.

4. **Autumn CVE Intelligence, SBOM & Reports**
   - **CVE Intel** (http://127.0.0.1:8787/function/cve-intel): click **Sync KEV** and **Refresh EPSS** (or **Import JSON** in offline mode).
   - **SBOM** (http://127.0.0.1:8787/function/sbom): upload CycloneDX/SPDX JSON, run **Scan OSV.dev**, compare snapshots with **Diff Latest 2**.
   - **Dashboard** (http://127.0.0.1:8787/dashboard): check the **Autumn Vulnerability Posture** panel.
   - **New Task Playbook**: choose **`cve_vuln_intel_lifecycle`**, then click **Final CVE Report** (`cve_final`) inside the task **Reports** tab.

---

## 4. Other Guides
- [Docker-Run.md](Docker-Run.md) — quick run / check / stop commands
- [full-clean.md](full-clean.md) — full clean wipe, optional cache prune, verify clean & fresh rebuild
- [Prompt.md](Prompt.md) — Wave 0–6 autonomous Swarm prompt (including Wave 4.5 CVE Intel)
