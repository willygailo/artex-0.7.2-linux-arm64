<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX Unified (`0.3.15-unified`)

**Autonomous authorized security assessment that keeps its receipts.**

Self-hosted multi-agent authorized security assessment and hardening. A planner
decomposes goals into waves, 17 specialist Swarm workers run real tools, and every
finding stays bound to the assets, HTTP traffic, and proof hashes that justify it.

[![Release](https://img.shields.io/github/v/release/willygailo/artex-0.7.2-linux-arm64?label=release&color=6b34db)](https://github.com/willygailo/artex-0.7.2-linux-arm64/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](https://github.com/BaaRai/ARTEX/blob/main/LICENSE)
[![X](web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Quick start](#quick-start) · [Install & Setup](W-Instalition.md) · [Docker Run](Docker-Run.md) · [Full Clean](full-clean.md) · [Playbooks (`GET /api/playbooks`)](#swarm-playbooks--reporting) · [Swarm & Features](#swarm-playbooks--reporting) · [Configuration](#configuration) · [Operations](#operations) · [Architecture](#architecture) · [Security](#security)

[![Join us on Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Follow me on X](web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

ARTEX Unified is a self-contained Docker distribution built from [`source-artex/`](source-artex/)
(Go `1.26.3` backend with embedded Next.js `^16.2.9` UI) + PostgreSQL `16-alpine`, running as
non-root `UID 10001` with persistent `./data/keys/jwt.key` and zero `ghcr.io/baarai/*` dependency.

- **It explores, it doesn't chat.** Goal decomposition, Brain-grounded hypothesis
  prioritization, wave-gated intent dispatch, worker execution, and write-back form
  a closed loop driven by dual graphs.
- **Two graphs, one audit trail.** The shared asset graph tracks *what exists*; the per-task
  exploration graph tracks *what was tried, what it produced, and why*.
- **Findings with receipts.** A recording MITM proxy (`:8788`), proof quality grading
  (`strong`/`moderate`/`weak`), deterministic SHA-256 proof hashes, immutable report snapshots
  (with `bundle_sha256` integrity headers), SARIF `partialFingerprints`, and a 15-domain
  hardening scorecard tie every report back to concrete evidence.
- **Autonomy with brakes.** Smart Target Drop preflight, human-in-the-loop approvals, scope
  and task-scoped RoE gates (with optional `ARTEX_STRICT_RBAC=1` approver≠actor separation),
  persistent JWT revocation, single-use 60s SSE tickets, RBAC & RoE audit UI (`/system/users`),
  rotating JSONL audit logging, turn budgets, noise pacing, prompt-injection framing
  (`ARTEX_UNTRUSTED_BOUNDARY=1`), and automatic secret redaction (`ARTEX_REDACT_SECRETS=1`).
- **Self-hosted, Local-AI & model-agnostic.** Bring your own Anthropic, OpenAI, OpenAI-compatible
  gateway, or **keyless local Ollama / `llama.cpp` / vLLM** endpoint (`--profile local-llm`,
  CPU/NVIDIA/ROCm, `15 GiB` default cap, `OLLAMA_NUM_PARALLEL=1`, **LLM Doctor** tool-call probe),
  plus optional Caddy auto-TLS (`--profile tls`), Prometheus + Grafana (`--profile observability`),
  and `systemd` service unit.

---

## Quick start

Use the dedicated single-purpose guides at the repo root:

| Guide | Purpose |
| :--- | :--- |
| [**W-Instalition.md**](W-Instalition.md) | One-shot install (`.env`, data dirs, build, 6 containers, MCP DB config, ScopeSentry login, checks) + 3-step browser setup |
| [**Docker-Run.md**](Docker-Run.md) | 3 copy-paste commands: **Auto Run All**, **Check All Healthy**, and **Stop All** |
| [**full-clean.md**](full-clean.md) | 1 copy-paste command to wipe and reset the ARTEX Docker stack only (leaves other projects and `.env` untouched) |
| **Playbooks** (`GET /api/playbooks`) | 8 built-in authorized methodologies including `authorized_lifecycle_v2` (Wave 0–6 with `rationale`, `fallback`, `assumptions`, `risk_gate`, and `likelihood × impact` exposure paths; replaces removed `Prompt.md`) |
| [**docs/security-hardening.md**](docs/security-hardening.md) | Linux + Docker Compose security hardening baseline and operations runbook |
| [**MAINTAINER.md**](MAINTAINER.md) | Maintainer notes and contact info |

### Services & addresses (`docker-compose.yml`)

| Service | Profile | Image | Address |
| :--- | :--- | :--- | :--- |
| **ARTEX Web UI** | *(default)* | `artex-unified:${ARTEX_VERSION:-0.3.15-unified}` | http://127.0.0.1:8787 |
| **Recording MITM Proxy** | *(default)* | *(same `artex` container)* | `http://127.0.0.1:8788` |
| **PostgreSQL** | *(default)* | `postgres:16-alpine` (digest-pinned) | internal (`artex-db-net`, `internal: true`) |
| **Playwright `browser` MCP** | `browser` | `artex-playwright-mcp:pinned` | `http://playwright-mcp:8931/mcp` *(internal, `artex-edge-net`)* |
| **ScopeSentry Web UI & MCP** | `scopesentry` | `autumn27/scopesentry` *(pin via `.env`)* | http://127.0.0.1:8082 · `http://scope-sentry:8082/mcp` *(internal)* |
| **ScopeSentry MongoDB / Redis** | `scopesentry` | `mongo:7.0.28` / `redis:7.0.11` (digest-pinned) | internal (`scopesentry-data-net`, `internal: true`) |
| **ScopeSentry Scan Worker** | `scan` *(optional)* | `autumn27/scopesentry-scan` *(pin via `.env`)* | internal (`scopesentry-data-net`, `internal: true`) |
| **Isolated Lab Target** | `lab` *(optional)* | `nginx:1.27-alpine` | `http://artex-lab-target/` *(internal only, zero egress)* |
| **Allowlist Egress Proxy** | `egress` *(optional)* | `ubuntu/squid:6.10-24.10_beta` | `http://egress-proxy:3128` *(internal, `deploy/egress/allowlist.conf`)* |
| **Local AI LLM (Ollama)** | `local-llm` *(optional)* | `ollama/ollama:0.6.8` *(pin via `.env`)* | `http://ollama:11434/v1` *(internal `artex-llm-net`, zero egress, `15 GiB` cap)* |
| **Caddy Auto-TLS Proxy** | `tls` *(optional)* | `caddy:2.9.1-alpine` *(pin via `.env`)* | `:80` / `:443` → `artex:8787` *(unbuffered SSE, `/metrics` blocked)* |
| **Prometheus + Grafana** | `observability` *(optional)* | `prom/prometheus:v3.2.1` + `grafana/grafana:11.5.2` | `127.0.0.1:9090` / `127.0.0.1:3001` *(scrapes `artex:8787/metrics`)* |

All host ports bind to `127.0.0.1` by default (`ARTEX_BIND_ADDR`).

---

## What's included

### Tooling (`source-artex/Dockerfile`)

- **43 core CLI tools** verified by `artex-toolcheck`:
  `curl`, `openssl`, `jq`, `whois`, `dig`, `host`, `nmap`, `httpx`, `nuclei`, `ffuf`, `katana`,
  `subfinder`, `dnsx`, `tlsx`, `naabu`, `cdncheck`, `mapcidr`, `asnmap`, `alterx`, `urlfinder`,
  `interactsh-client`, `gau`, `waybackurls`, `assetfinder`, `gospider`, `hakrawler`, `jsluice`,
  `qsreplace`, `unfurl`, `anew`, `subzy`, `favirecon`, `mantra`, `sslscan`, `dnsrecon`, `wafw00f`,
  `whatweb`, `gobuster`, `arjun`, `sqlmap`, `dalfox`, `rg`, `python3`.
- **Optional build packs** (set as build args; [W-Instalition.md](W-Instalition.md) enables the
  first three packs for **54** tools):
  - `INSTALL_SKILL_TOOLS=1`: `gitleaks` `8.24.2`, `trufflehog` `3.88.14`, `feroxbuster` `2.11.0`, `testssl.sh` `3.2.5` (optional `GITLEAKS_SHA256`, `TRUFFLEHOG_SHA256`, `FEROXBUSTER_SHA256`, `TESTSSL_SHA256`)
  - `INSTALL_DEVSECOPS_TOOLS=1`: `trivy` `0.77.0`, `syft` `1.20.0`, `semgrep` (optional `TRIVY_SHA256`, `SYFT_SHA256`)
  - `INSTALL_CLOUD_IAC_TOOLS=1`: `checkov`, `osv-scanner` `1.9.2`, `grpcurl` `1.9.2`, `websocat` `1.14.0` (optional `OSV_SCANNER_SHA256`, `GRPCURL_SHA256`, `WEBSOCAT_SHA256`)
  - `INSTALL_CVE_TOOLS=1` *(default `0`)*: `grype` `0.90.0`, `pip-audit` (optional `GRYPE_SHA256`)
  - `INSTALL_ORIGIN_IP_TOOLS=1` *(default `0`)*: `zano-cfleak`, `cloudrip`, `cloakquest3r`, `origin-ip-bypass`
  - `INSTALL_REDTEAM_API_PACK=1` *(Tier B, default `0`)*: `kiterunner` `1.0.2`, `jwt_tool`, `sslyze` `7.0.1`, `schemathesis` `4.36.3`, `dirsearch` `v0.5.0`
  - `INSTALL_CICD_IAC_PACK=1` *(Tier C, default `0`)*: `actionlint` `1.7.12`, `zizmor` `1.33.1`, `hadolint` `2.17.0`, `conftest` `0.71.1`, `cosign` `3.1.7`, `yq` `4.55.1`
  - `INCLUDE_BBOT=1` *(default `0`)*: `bbot`
  - `REQUIRE_TOOL_SHA256=1` *(default `1` in `docker-compose.yml` & `.env.example`; `0` in standalone `Dockerfile`)*: fail closed against [`deploy/tool-pins.env`](deploy/tool-pins.env) (**33** verified dual-arch `amd64`/`arm64` SHA-256 pins, installed via [`scripts/docker-install-packs.sh`](scripts/docker-install-packs.sh))
- **Assets**: `nuclei-templates`, `sqlmap`, [`wordlists/`](wordlists/) (**5,123** priority-ordered curated entries / ~47.5 KB across `common.txt`, `api.txt`, `subdomains.txt`, `params.txt`, plus `well-known-security.txt`, `tech-cpe-map.json` with **53** mappings incl. AI/cloud/gateway stacks, and `cve-references.json` with **6** primary feeds, exposed via `WORDLISTS_DIR` & `FFUF_WORDLISTS_DIR`, plus `fetch-seclists.sh` with `--verify-local`, `--only`, `--refresh`, and `--clean-cache`), **15** declarative hardening YAML policy packs in [`policies/hardening/`](policies/hardening/) (baked into `/app/policies/hardening` and mounted read-only via `ARTEX_POLICIES_DIR`), and [`Memory-Research-Autumn/AI-memory.md`](Memory-Research-Autumn/AI-memory.md) + **12 compact curated knowledge packs** in [`Memory-Research-Autumn/knowledge/`](Memory-Research-Autumn/knowledge/INDEX.md) (mounted read-only at `/opt/knowledge/knowledge:ro`, auto-seeded into PostgreSQL `kb_documents` via `ARTEX_KB_AUTOSEED=1`, manual `POST /api/brain/kb/sync`; raw numbered files quarantined outside Git/Docker/KB).

### 47 host skills / 46 mounted ([`skills/`](skills/))

`api-recon`, `api-security`, `asset-inventory-classification`, `auth-oauth-sso-audit`,
`bbot-recon`, `cicd-pipeline-audit`, `cloud-storage-exposure`, `cms-framework-audit`,
`codeaudit`, `contact-metadata-hygiene`, `cors-csp-audit`, `cve-intelligence`,
`cvss-epss-scoring`, `database-exposure-audit`, `detection-telemetry-audit`, `dns-audit`,
`ecosystem-cve-audit`, `executive-reporting`, `finding-evidence`, `ghidra`,
`graphql-jwt-audit`, `gsc-sast`, `iac-cloud-posture`, `kubernetes-container-audit`,
`llm-ai-mcp-audit`, `mobile-api-audit`, `network-service-recon`, `nuclei-scan`,
`origin-ip-reveal`, `patch-diff`, `playwright-cli`, `purple-team-validation`, `rea`,
`red-team-planner`, `remediation-tracking`, `scopesentry`, `secrets-hygiene`,
`ssh-ftp-smb-posture`, `supply-chain-sbom`, `third-party-code-review`,
`vulnerability-correlation`, `waf-cdn-hygiene`, `web-app-testing`,
`web-content-discovery`, `websocket-grpc-audit`, `web-tls-headers`.
*(Quarantined: `skills/edr-bypass-re` remains excluded via `.dockerignore` and is not mounted or used.)*

### 15 hardening policy packs ([`policies/hardening/`](policies/hardening/))

`ai-llm-mcp.yaml`, `api-graphql-realtime.yaml`, `auth-session-sso.yaml`, `cloud-edge-waf.yaml`,
`cve-kev-hygiene.yaml`, `database-cache-hardening.yaml`, `dns-email.yaml`,
`endpoint-network-firmware.yaml`, `http-cors-csp.yaml`, `linux-host-ssh.yaml`,
`logging-observability-backup.yaml`, `reverse-proxy-edge.yaml`, `secrets-hygiene.yaml`,
`supply-chain-iac-k8s.yaml`, `tls-transport.yaml`.

---

## Swarm, playbooks & reporting

- **17 Swarm specialist workers** (`source-artex/agent/swarm_roles.go`), seeded with underscore
  keys and controlled via `GET /api/tasks/{id}/swarm` and
  `PATCH /api/tasks/{id}/swarm/roles/{role}`:
  `recon_worker`, `service_worker`, `nuclei_worker`, `webapp_worker`, `secrets_worker`,
  `verifier_worker`, `cms_worker`, `sast_worker`, `browser_worker`, `cloud_worker`,
  `osint_scope_worker`, `auth_sso_worker`, `iac_k8s_worker`, `realtime_api_worker`,
  `purple_team_worker`, `cve_intel_worker`, `remediation_worker`.
- **Smart Target Drop & Preflight Gate** (`POST /api/tasks/preflight`, `source-artex/server/preflight.go`):
  normalizes URL/IP/CIDR/domain inputs, checks built-in intercept/RoE rules, recommends matching
  playbooks/Swarm roles, and requires explicit operator confirmation before launch.
- **Defensive Brain KB, Structured Brainstorming, Eval Loop & 15-Domain Hardening**
  (`source-artex/brain/`, `source-artex/hardening/`, `source-artex/eval/`, `source-artex/surface/`,
  `policies/hardening/`):
  - **Brain KB & Proposals:** `GET /api/brain/kb/search`, `POST /api/brain/kb`, `POST /api/brain/correlate`, `GET/POST /api/brain/proposals`, `PATCH /api/brain/proposals/{id}`.
  - **Task Hypotheses & Weakspot Board:** `GET/POST /api/tasks/{id}/hypotheses`, `PATCH /api/tasks/{id}/hypotheses/{hid}` (also wired directly into the Planner via `brain_kb_search`, `brain_correlate`, `list_hardening_gaps`, `record_hypotheses`, `update_hypothesis_status`, `list_hypotheses`, and `propose_kb_improvement`). Preflight `InitialHypotheses`, `DraftWavePlan`, `ApprovalGates`, `Assumptions`, and `FallbackDefaults` persist automatically on `POST /api/tasks`.
  - **Hardening Policies & Task-Scoped Drift:** `GET /api/hardening/policies`, `GET /api/hardening/scorecard`, `POST /api/hardening/snapshots`, `GET /api/hardening/drift` (optional `?task_id=`).
  - **Human-Gated Eval Loop:** `GET/POST /api/eval/feedback`, `GET/POST /api/eval/runs`, `POST /api/eval/calibrate`.
  - **5-Layer Read-Only Surface & Exposure Map:** `GET /api/tasks/{id}/surface`, `POST /api/tasks/{id}/surface/rebuild` (`dns`, `firewall`, `db` → *Access, Encryption & Backup Posture*, `process`, `files`), including deterministic `AssetGroup` rollups (`/24` IPv4, `/64` IPv6) and `BuildExposurePaths` multi-hop read-only choke-point fixes scored by `likelihood × impact` (`likelihood_score`, `impact_score`, `risk_score`, `risk_reduced`).
- **Intent Lifecycle Metadata, Opt-In Strict Wave Gates & Wave 6 Auto-Chaining** (`source-artex/agent/tools.go`, `source-artex/server/engine_swarm.go`):
  - `add_intent` accepts optional secret-redacted `rationale`, `fallback`, `assumptions`, and `risk_gate` (`read_only` | `requires_approval` | `destructive_blocked`; `destructive_blocked` is rejected).
  - Opt-in `strict_wave_gates` on task creation blocks claiming Wave `N` while Waves `0..N-1` still have open/running intents (defaults to `false`).
  - Confirmed findings matching `ARTEX_AUTO_CHAIN_SEVERITIES` (default `critical,high`, always including `is_kev=true`) auto-chain once into `cve_intel_worker` (when CVE/ecosystem metadata exists) → `purple_team_worker` → `remediation_worker` (`DisableBash: true`).
- **CVE Intelligence, SBOM & Remediation Tracking** (`source-artex/server/cve_api.go`, `source-artex/server/sbom_api.go`):
  `GET /api/cve/search`, `POST /api/cve/sync`, `GET /api/cve/sync/status`, `POST /api/cve/import`,
  `POST /api/cve/correlate/{taskID}`, `GET /api/cve/{id}`, `POST /api/findings/{id}/cve-enrich`,
  `GET/PUT /api/findings/{id}/remediation`, `GET /api/dashboard/vuln-posture`,
  `GET /api/sbom`, `POST /api/sbom/upload`, and `GET /api/sbom/diff` (also callable by agents via `sbom_diff`).
- **8 methodology playbooks** (`GET /api/playbooks`, `source-artex/server/playbooks.go`):
  `web_wstg`, `api_top10`, `external_asm`, `cloud_iac_k8s`, `whitebox_supply_chain`,
  `full_enterprise_swarm`, `cve_vuln_intel_lifecycle`, `authorized_lifecycle_v2`.
- **`ingest_scan_output` (19 formats)** (`source-artex/ingest/ingest.go`):
  `nuclei-jsonl`, `ffuf-json`, `httpx-jsonl`, `nmap-xml`, `subfinder-jsonl`, `dnsx-jsonl`,
  `trivy-json`, `syft-cyclonedx`, `spdx-json`, `osv-scanner-json`, `grype-json`,
  `npm-audit-json`, `pip-audit-json`, `composer-audit-json`, `govulncheck-json`,
  `checkov-json`, `gitleaks-json`, `semgrep-json`, `sarif`.
- **Auth, RBAC & Task-scoped Authorization / RoE** (`source-artex/server/auth.go`, `source-artex/db/auth_store.go`, `source-artex/server/roe_api.go`):
  - Persistent PostgreSQL JWT revocation (`revoked_jwts`), global `token_version` invalidation on admin password change, optional `approval_users` multi-operator RBAC (`admin`/`operator`/`approver`/`viewer`), `requireRole` enforcement on RoE & intercept decision routes, and single-use 60s `POST /api/auth/sse-ticket` tokens for EventSource streams.
  - `GET /api/tasks/{id}/roe`, `PUT /api/tasks/{id}/roe`, `POST /api/tasks/{id}/roe/revoke`, and `GET /api/roe/audit`: manages client/auth-ref/profile, explicit allowlist entries, and immutable `roe_audit_log` entries (optional `ARTEX_STRICT_RBAC=1` enforces approver≠actor).
  - RBAC Users & Audit UI (`/system/users`, `GET/POST /api/users`, `PATCH /api/users/{id}`): manage secondary `admin`/`approver`/`operator`/`viewer` accounts without raw SQL.
  - All 5 frontend `EventSource` callers exchange JWTs for single-use 60s `POST /api/auth/sse-ticket` tokens (`ARTEX_DISABLE_LEGACY_SSE_TOKEN=1` disables legacy `?token=` fallback).
- **Local AI LLM & Air-Gapped CVE Operations** (`source-artex/agent/llm_doctor.go`, `scripts/cve-offline-sync.sh`):
  - Keyless local OpenAI-compatible support (`IsLocalEndpoint` / `EffectiveAPIKey`) for Ollama, `llama.cpp`, and vLLM — cloud endpoints still require API keys.
  - **LLM Doctor** (`POST /api/llm/doctor` + **System → LLM** button) verifies reachability, latency, and real structured JSON tool-call compliance before assigning roles.
  - Offline CISA KEV / snapshot verification & import via `scripts/cve-offline-sync.sh` (`ARTEX_CVE_INTEL_ONLINE=0`).
- **Proof quality, hardening scorecard, metrics & immutable report snapshots** (`source-artex/db/proof_quality.go`,
  `source-artex/report/hardening.go`, `source-artex/server/task_reports_api.go`,
  `source-artex/server/finding_traffic_export.go`, `source-artex/server/metrics.go`):
  - Grades each finding's proof as `strong`, `moderate`, or `weak` (unverified traffic proof capped at `moderate`; refuted/`false_positive` at `weak`), supports explicit verification updates via `verify_finding`, and computes a deterministic SHA-256 proof digest (`ComputeProofHash`).
  - Computes a dynamic 15-domain `0–100` hardening baseline scorecard (`BuildHardeningScorecard` loading `policies/hardening/*.yaml`) and embeds ranked `likelihood × impact` exposure paths, choke-point fixes, explicit assumptions, and fallback logs in Markdown/HTML report snapshots.
  - Task report APIs: `GET /api/tasks/{id}/reports`, `POST /api/tasks/{id}/reports/generate`
    (`live`, `paused`, `stopped`, `final`, `cve_final` — persisting immutable `findings_json`/`csv_body` snapshots), and
    `GET /api/tasks/{id}/reports/{rid}/download` supporting `html`, `md`/`markdown`, `sarif`
    (SARIF 2.1.0 with `partialFingerprints`), `json`, `csv` (CWE-1236 formula-neutralized), and `md-zip` (redacted dumps + SHA-256 `PROOF_MANIFEST.txt`).
  - Findings export endpoint: `GET /api/exploration/findings/export`.
  - Prometheus metrics endpoint: `GET /metrics` (loopback-only or `ARTEX_METRICS_ENABLED=1`, zero secret/target labels).
- **Multi-LLM failover chain**: configure profiles in **System → LLM** and assign an ordered
  `llm_profile_ids` chain per task via `PUT /api/tasks/{id}/llm` (role-aware resolver via `SetRoleLLMResolver`; `GET /api/tasks/{id}/llm/resolution` inspects resolution).

---

## Screenshots

| Tasks | Findings |
| :---: | :---: |
| ![Tasks](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/tasks.png) | ![Findings](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/findings.png) |

| Task execution: sessions and tool calls | Exploration graph |
| :---: | :---: |
| ![Execution](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/sessions.png) | ![Exploration graph](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/graph.png) |

| Asset coverage graph | Traffic recording |
| :---: | :---: |
| ![Asset coverage graph](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/assets_test.png) | ![Traffic](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/traffic.png) |

| Human-in-the-loop chat | Interception approvals |
| :---: | :---: |
| ![Chat](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/chat.png) | ![Interception](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/intercept.png) |

<details>
<summary>More screenshots (assets, agents, LLM, logs)</summary>

| Assets | Agent management |
| :---: | :---: |
| ![Assets](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/assets.png) | ![Agent](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/agents.png) |

| LLM configuration | Backend logs |
| :---: | :---: |
| ![LLM](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/llm.png) | ![Logs](https://raw.githubusercontent.com/BaaRai/ARTEX/main/screenshots/logs.png) |

</details>

---

## How it works

### Dual-graph architecture

- **Asset graph (shared across tasks):** `root_domain / subdomain / ip / service / app / endpoint`,
  owned by companies. Deduplication and containment are computed by the program.
- **Exploration graph (per task):** `goal / intent / fact / finding / hint` nodes linked by
  `spawns / derived_from / yields / proves` edges.
- **Anchors:** `exploration_anchors(node_id, asset_id)` connects exploration nodes to concrete
  assets for coverage tracking.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (shared)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph overview + coverage/scope)
  P->>FR: dispatch 0..N intents (wave / depends_on / role)
  W->>FR: claim intent
  W->>DB: fetch anchored assets
  W->>PX: execute tools (traced via MITM proxy)
  PX-->>W: response
  W->>DB: write back fact / asset / finding + proof
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

---

## Configuration

Copy [`.env.example`](.env.example) to `.env` (`chmod 600 .env`) and run
`docker compose --profile browser --profile scopesentry up -d` after edits. Key variables read by
[`docker-compose.yml`](docker-compose.yml) and `source-artex/`:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `COMPOSE_PROFILES` | *(blank in `.env.example`)* | Comma-separated profiles (`browser,scopesentry`, optional `scan`, `lab`, `egress`) |
| `ARTEX_VERSION` | `0.3.15-unified` | Image tag for `artex-unified` |
| `ARTEX_DOCKERFILE` | `source-artex/Dockerfile` | Switch to `source-artex/Dockerfile.from-source` for clean online/CI multi-stage builds |
| `ARTEX_BIND_ADDR` | `127.0.0.1` | Host bind address for ports `8787` and `8082` |
| `ARTEX_MEM_LIMIT` / `POSTGRES_MEM_LIMIT` | `2048m` / `1024m` | Container memory caps for `artex` and `postgres` |
| `TIMEZONE` | `Asia/Manila` | Timezone for ScopeSentry services |
| `PLAYWRIGHT_MCP_TAG` / `PLAYWRIGHT_MCP_SPEC` | `pinned` / `@playwright/mcp@0.0.88` | Local Playwright MCP image tag and pinned npm package specifier |
| `SCOPESENTRY_IMAGE` / `SCOPESENTRY_SCAN_IMAGE` | `autumn27/scopesentry:latest` / `autumn27/scopesentry-scan:latest` | Override with pinned version tags or `@sha256` digests in production |
| `LAB_TARGET_IMAGE` | `nginx:1.27-alpine` | Image used by the optional isolated `lab` profile |
| `POSTGRES_USER` / `POSTGRES_DB` / `POSTGRES_PASSWORD` | `artex` / `artex` / *(required)* | Bundled PostgreSQL credentials |
| `ARTEX_PG_DSN` or `ARTEX_PG_HOST`/`PORT`/`USER`/`PASSWORD`/`DBNAME`/`SSLMODE` | *(set by Compose; `SSLMODE=disable`)* | External or custom PostgreSQL connection (keep `disable` only on `internal: true` `artex-db-net`) |
| `ARTEX_STRICT_SECURITY` / `ARTEX_DISABLE_SELFUPDATE` | `1` / `1` | Strict runtime security posture and disables in-container self-update |
| `ARTEX_CORS_ORIGINS` | *(empty)* | Explicit CORS origin allowlist (empty = same-origin only) |
| `ARTEX_MIN_PASSWORD_LEN` / `ARTEX_JWT_TTL_HOURS` / `ARTEX_LOGIN_MAX_ATTEMPTS` | `12` / `24` / `5` | Auth hardening controls for operator accounts and JWT lifetime |
| `ARTEX_STRICT_RBAC` | `0` | Set `1` to enforce approver≠actor separation on RoE approvals |
| `ARTEX_METRICS_ENABLED` | `0` | Set `1` to expose Prometheus `GET /metrics` beyond loopback |
| `ARTEX_AUDIT_LOG_PATH` | `/app/data/audit.jsonl` | Rotating durable JSONL audit sink (`25 MiB × 5`, mode `0600`) |
| `ARTEX_CVE_INTEL_ONLINE` / `ARTEX_CVE_CACHE_TTL_HOURS` | `1` / `24` | Enables live NVD/CVE.org/KEV/OSV/GHSA/EPSS feeds and cache TTL |
| `NVD_API_KEY` / `GITHUB_TOKEN` | *(empty)* | Optional API tokens raising NVD and GHSA rate limits |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | *(empty)* | Fallback env API keys (configure UI profiles in **System → LLM**) |
| `ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY` | *(empty)* | Optional LLM/feed overrides (`ARTEX_LLM_PROXY` also proxies `cveintel` feeds; `ARTEX_LLM_STREAM=0` disables streaming) |
| `ARTEX_LLM_RESPONSE_HEADER_TIMEOUT` | `5m` | Max wait for LLM HTTP response headers |
| `ARTEX_LLM_STREAM_IDLE_TIMEOUT` | `3m` | Max idle gap between SSE stream chunks |
| `ARTEX_UNTRUSTED_BOUNDARY` | `1` | Frames external tool outputs between nonce-tagged markers (`0` disables) |
| `ARTEX_REDACT_SECRETS` | `1` | Masks keys, tokens, cookies, JWTs, DB URIs, and auth headers in reports/notifications (`0` disables) |
| `ARTEX_NOISE_PROFILE` | `off` | Worker pacing: `off` \| `quiet` \| `balanced` \| `aggressive` |
| `ARTEX_TARGET_USER_AGENT` | *(empty)* | Custom HTTP `User-Agent` directive for workers |
| `ARTEX_TASK_BUDGET_TURNS` | `0` | Fallback max turns for task planner/mainagent (`0` = unlimited) |
| `ARTEX_INTENT_BUDGET_TURNS` | `0` | Fallback max turns per worker intent (`0` = unlimited) |
| `ARTEX_FAILLOOP_REPEAT` | `3` | Identical-error repeat count before loop-guard pivot hint |
| `ARTEX_ANTIPOLL_REPEAT` | `3` | Identical-poll repeat threshold (`0` disables) |
| `ARTEX_ANTIPOLL_EXTRA_TOOLS` | *(empty)* | Additional tool names/prefixes (e.g., `foo_*`) for anti-poll |
| `ARTEX_JWT_KEY_DIR` | `/app/keys` | Persistent directory for `jwt.key` |
| `ARTEX_POLICIES_DIR` | `/app/policies/hardening` | Directory of declarative 13-domain hardening YAML policy packs |
| `ARTEX_CONFIG` / `ARTEX_SKILL_DIR` | *(defaults)* | Optional config JSON path and skills directory overrides |
| `MONGO_INITDB_ROOT_USERNAME` / `MONGO_INITDB_ROOT_PASSWORD` / `REDIS_PASSWORD` | `admin` / *(required)* / *(required)* | ScopeSentry MongoDB and Redis credentials |

---

## Operations

All root helper scripts live in `scripts/` (root `update.sh`, `start.sh`, `install.sh`, and
`backup.sh` are not used in the unified stack):

| Command | What it does |
| :--- | :--- |
| [`./scripts/ops.sh`](scripts/ops.sh) `doctor` | Checks `.env`/`data/keys` perms, skills count, Compose configs (incl. `lab`), containers, `artex` UID/`jwt.key`, MCP rows, UI HTTP codes (`:8787`, `:8082`), and runs `validate.sh` |
| [`./scripts/ops.sh`](scripts/ops.sh) `backup` | Saves verified backups (+ optional `--encrypt` via `age`/`gpg` and `SHA256SUMS`) of `artex-postgres`, `./data/keys/`, `./data/artex/` (`--no-artex-data` skips), and running `scopesentry-mongodb` into `./backups/` (`--keep N` rotates) |
| [`./scripts/ops.sh`](scripts/ops.sh) `verify-backup <dir>` | Verifies `SHA256SUMS` and runs an ephemeral `--network none` Postgres restore test to prove dumps are recoverable |
| [`./scripts/cve-offline-sync.sh`](scripts/cve-offline-sync.sh) | Fetches, SHA-256-verifies, and imports offline CISA KEV/CVE JSON snapshots for air-gapped deployments (`ARTEX_CVE_INTEL_ONLINE=0`) |
| [`./scripts/swarm-smoke.sh`](scripts/swarm-smoke.sh) | Verifies all active stack containers are healthy, `artex` `uid=10001` + `jwt.key`, `/readyz` + UIs (`:8787`, `:8082`), internal MCPs, `≥ 42` skills, `≥ 10` hardening policy packs, all 17 seeded Swarm agents, `artex-toolcheck`, and optional `artex-lab-target` |
| [`./scripts/stage-tools.sh`](scripts/stage-tools.sh) | Compiles `source-artex/` and stages Linux binaries, `nuclei-templates`, and `sqlmap` into `.docker-staging/` (`--with-frontend`, `--binary-only`) |
| [`./scripts/validate.sh`](scripts/validate.sh) | Validates shell syntax (incl. `cve-offline-sync.sh`), all 44 `SKILL.md` frontmatters, all 15 `policies/hardening/*.yaml` packs, 33 SHA-256 pins, observability configs, wordlist hygiene & 53 CVE/CPE mappings, root doc links, git hygiene, all Compose overlays (`local-llm`, `tls`, `observability`, `egress`, `apparmor`, `gvisor`, `lab`), `go vet ./...`, and optional `hadolint`/`trivy config` |

### Rebuild after code changes

```bash
ARTEX_SKIP_NPM_CI=1 ./scripts/stage-tools.sh --with-frontend --binary-only
docker compose build artex && docker compose --profile browser --profile scopesentry up -d
```

For clean online/CI multi-stage builds without `.docker-staging/`, use
[`source-artex/Dockerfile.from-source`](source-artex/Dockerfile.from-source).

### Optional sidecars

```bash
# Isolated local lab target (zero internet egress -> http://artex-lab-target/)
docker compose -f docker-compose.yml -f docker-compose.lab.yml --profile lab up -d

# Active ScopeSentry scan worker node
docker compose --profile scan up -d scopesentry-scan

# Stronger syscall sandboxing via gVisor (requires runsc in Docker daemon.json)
docker compose -f docker-compose.yml -f docker-compose.gvisor.yml up -d

# AppArmor confinement overlay (load deploy/apparmor/artex-profile first via scripts/load-apparmor.sh)
docker compose -f docker-compose.yml -f docker-compose.apparmor.yml up -d

# Optional Squid allowlist egress proxy (set ARTEX_LLM_PROXY=http://egress-proxy:3128)
docker compose --profile egress up -d egress-proxy

# Optional Local AI LLM (Ollama CPU default 15 GiB, OLLAMA_NUM_PARALLEL=1)
docker compose -f docker-compose.yml -f docker-compose.local-llm.yml --profile local-llm up -d
# Add -f docker-compose.local-llm.nvidia.yml (CUDA) or -f docker-compose.local-llm.rocm.yml (AMD ROCm)

# Optional Caddy auto-TLS reverse proxy (unbuffered SSE, /metrics blocked externally)
docker compose -f docker-compose.yml -f docker-compose.tls.yml --profile tls up -d

# Optional Prometheus + Grafana observability stack (loopback only)
ARTEX_METRICS_ENABLED=1 docker compose -f docker-compose.yml -f docker-compose.observability.yml --profile observability up -d

# Linux boot service unit: deploy/systemd/artex.service
```

### Legacy prebuilt GHCR stack (archived reference)

Prebuilt configs remain preserved under [`artex-docker/`](artex-docker/) and
[`scopesentry-docker/`](scopesentry-docker/). `artex-docker/docker-compose.ghcr.yml` defaults to
`ARTEX_IMAGE_TAG=0.7.1` (override with `0.7.2` as needed) and uses `ARTEX_SANDBOX=required` with
`artex-runner` (`--profile build-only` pulls `artex-worker` and `artex-egress-proxy`). Those files
are separate from the unified root stack, which runs directly inside `artex-unified` as non-root
`UID 10001` without `artex-runner`.

---

## Architecture

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js ^16.2.9 (go:embed)"]
    UI["Dashboard · Tasks · Surface Map · Assets · Brain KB · Eval Loop · Hardening · CVE Intel · SBOM · Traffic · Reports"]
  end
  subgraph SRV["server (Go 1.26.3 net/http)"]
    API["REST /api/* · preflight · JWT auth · SSE"]
    ENG["Swarm engine (waves 0–6, wave gates)"]
    MGR["Manager · task / engine / store lifecycle"]
  end
  subgraph AG["agent"]
    GO["goals · playbooks"]
    PL["planner · Brain/Hardening loop"]
    WK["17 Swarm specialist workers"]
    MA["mainagent · human-in-the-loop"]
  end
  subgraph DB["PostgreSQL 16"]
    AGRAPH["Asset graph · assets / companies / task_roe"]
    EGRAPH["Exploration graph · nodes / hypotheses / surface_links / reports"]
    BGRAPH["Brain KB · eval_runs / hardening_snapshots / cve_intel / sbom"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Recording MITM proxy (:8788)"]
    GUARD["guard / redact / intercept"]
    ING["ingest_scan_output (19 formats)"]
    EXT["MCP (browser, ScopeSentry) · 43 mounted skills · 13 policies · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK --> PROXY
  WK --> GUARD
  WK --> ING
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

---

## Security

Please report vulnerabilities privately through upstream GitHub Security Advisories; see
[SECURITY.md](https://github.com/BaaRai/ARTEX/blob/main/SECURITY.md).

- **Runtime hardening:** `artex` runs as non-root `UID/GID 10001` (`playwright-mcp` as `10002:10002`) with `init: true`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, bounded `tmpfs` mounts, and hardened `seccomp=./deploy/seccomp/artex-default.json` (blocks `io_uring_*`, `open_tree`, `move_mount`, `fs*`, `pidfd_getfd`, `memfd_secret`). Optional overlays enable AppArmor ([`docker-compose.apparmor.yml`](docker-compose.apparmor.yml) + [`deploy/apparmor/artex-profile`](deploy/apparmor/artex-profile)), gVisor `runsc` ([`docker-compose.gvisor.yml`](docker-compose.gvisor.yml)), and allowlist egress proxying (`--profile egress`, [`deploy/egress/allowlist.conf`](deploy/egress/allowlist.conf)).
- **Network segmentation & digest pinning:** `postgres` runs on `internal: true` `artex-db-net`; ScopeSentry MongoDB/Redis run on `internal: true` `scopesentry-data-net`; all three data-store images are `@sha256` digest-pinned in `docker-compose.yml`; CI generates SBOMs with pinned Syft.
- **Loopback, RBAC & strict app defaults:** ports `8787`, `8788`, and `8082` bind to `127.0.0.1` unless `ARTEX_BIND_ADDR` is changed; `GET /metrics` defaults to loopback-only; `ARTEX_STRICT_SECURITY=1`, `ARTEX_DISABLE_SELFUPDATE=1`, `REQUIRE_TOOL_SHA256=1` (Compose), persistent JWT revocation + `token_version`, optional `ARTEX_STRICT_RBAC=1`, and rotating `ARTEX_AUDIT_LOG_PATH=/app/data/audit.jsonl` (`25 MiB × 5`) keep audit trails durable.
- **Quarantined content:** untracked `nukerat-1.11.1/` and `skills/edr-bypass-re/` are excluded from Git/Docker builds (`.gitignore` / `.dockerignore`) and never wired into ARTEX runtime images.
- **Persistent keys & `.env` hygiene:** keep `.env` at `chmod 600` and `./data/keys/` at `chmod 700`.
- **Prompt-injection & secret guards:** `ARTEX_UNTRUSTED_BOUNDARY=1` frames tool output as untrusted data; `ARTEX_REDACT_SECRETS=1` masks credentials in reports and notifications.
- **Isolated lab overlay:** `artex-lab-internal` in [`docker-compose.lab.yml`](docker-compose.lab.yml) / [`docker-compose.yml`](docker-compose.yml) sets `internal: true` (zero internet egress). See [`docs/security-hardening.md`](docs/security-hardening.md) for the full runbook.

---

## About, references & license

Community continuation of ARTEX (originally by [Autumn-27](https://github.com/Autumn-27), upstream
maintained at [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX); see
[CHANGELOG.md](https://github.com/BaaRai/ARTEX/blob/main/CHANGELOG.md)). Prior art:
[Cairn](https://github.com/oritera/Cairn) and [AegisHook](https://github.com/RuoJi6/AegisHook).

Licensed under **GNU Affero General Public License v3.0 (AGPL-3.0)** — see
[LICENSE](https://github.com/BaaRai/ARTEX/blob/main/LICENSE). Derivative works distributed or
offered over a network must disclose corresponding complete source code under AGPL-3.0.

**Authorized use only:** Use ARTEX strictly against systems you own or have explicit written
authorization to test within agreed scope and rules of engagement. Do not use it for unauthorized
scanning, exploitation, data theft, DoS, or illegal activity. This software is provided "as is",
without warranty; all legal responsibility rests with the user.

---

## Maintainer

<div align="center">

<a href="https://github.com/willygailo">
  <img src="https://github.com/willygailo.png?size=120" width="120" height="120" alt="willygailo GitHub Avatar" style="border-radius: 50%;" />
</a>

### **[@willygailo](https://github.com/willygailo)**

Custom Docker Stack · Skills & Prompt Library · Authorized Security Testing

[![GitHub Profile](https://img.shields.io/badge/GitHub-willygailo-181717?style=for-the-badge&logo=github)](https://github.com/willygailo)
[![Facebook](https://img.shields.io/badge/Facebook-willy.jr.carnasa.gailo-1877F2?style=for-the-badge&logo=facebook&logoColor=white)](https://web.facebook.com/https.willy.jr.carnasa.gailo2026.2027)
[![Releases](https://img.shields.io/badge/Releases-artex--0.7.2--linux--arm64-0969DA?style=for-the-badge&logo=github)](https://github.com/willygailo/artex-0.7.2-linux-arm64/releases)
[![Issues](https://img.shields.io/badge/Issues-Report%20Bug-D73A4A?style=for-the-badge&logo=github)](https://github.com/willygailo/artex-0.7.2-linux-arm64/issues)

[GitHub](https://github.com/willygailo) · [Facebook](https://web.facebook.com/https.willy.jr.carnasa.gailo2026.2027) · [MAINTAINER.md](MAINTAINER.md) · [CONTRIBUTORS.md](CONTRIBUTORS.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

</div>
