<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX Unified (`0.3.15-unified`)

**Autonomous penetration testing that keeps its receipts.**

Self-hosted multi-agent offensive security. A planner decomposes goals into waves,
17 specialist Swarm workers run real tools, and every finding stays bound to the
assets, HTTP traffic, and proof hashes that justify it.

[![Release](https://img.shields.io/github/v/release/willygailo/artex-0.7.2-linux-arm64?label=release&color=6b34db)](https://github.com/willygailo/artex-0.7.2-linux-arm64/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](https://github.com/BaaRai/ARTEX/blob/main/LICENSE)
[![X](web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Quick start](#quick-start) · [Install & Setup](W-Instalition.md) · [Docker Run](Docker-Run.md) · [Full Clean](full-clean.md) · [Swarm Prompt](Prompt.md) · [Swarm & Features](#swarm-playbooks--reporting) · [Configuration](#configuration) · [Operations](#operations) · [Architecture](#architecture) · [Security](#security)

[![Join us on Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Follow me on X](web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

ARTEX Unified is a self-contained Docker distribution built from [`source-artex/`](source-artex/)
(Go `1.26.3` backend with embedded Next.js `^16.2.9` UI) + PostgreSQL `16-alpine`, running as
non-root `UID 10001` with persistent `./data/keys/jwt.key` and zero `ghcr.io/baarai/*` dependency.

- **It explores, it doesn't chat.** Goal decomposition, wave-gated intent dispatch, worker
  execution, and write-back form a closed loop driven by dual graphs.
- **Two graphs, one audit trail.** The shared asset graph tracks *what exists*; the per-task
  exploration graph tracks *what was tried, what it produced, and why*.
- **Findings with receipts.** A recording MITM proxy (`:8788`), proof quality grading
  (`strong`/`moderate`/`weak`), deterministic SHA-256 proof hashes, and a 10-domain hardening
  scorecard tie every report back to concrete evidence.
- **Autonomy with brakes.** Human-in-the-loop approvals, scope and task-scoped RoE gates, turn
  budgets, noise pacing, prompt-injection framing (`ARTEX_UNTRUSTED_BOUNDARY=1`), and automatic
  secret redaction (`ARTEX_REDACT_SECRETS=1`).
- **Self-hosted and model-agnostic.** Bring your own Anthropic, OpenAI, OpenAI-compatible gateway,
  or local Ollama endpoint.

---

## Quick start

Use the dedicated single-purpose guides at the repo root:

| Guide | Purpose |
| :--- | :--- |
| [**W-Instalition.md**](W-Instalition.md) | One-shot install (`.env`, data dirs, build, 6 containers, MCP DB config, ScopeSentry login, checks) + 3-step browser setup |
| [**Docker-Run.md**](Docker-Run.md) | 3 copy-paste commands: **Auto Run All**, **Check All Healthy**, and **Stop All** |
| [**full-clean.md**](full-clean.md) | 1 copy-paste command to wipe and reset the ARTEX Docker stack only (leaves other projects and `.env` untouched) |
| [**Prompt.md**](Prompt.md) | One-shot Wave 0–6 autonomous Swarm assessment prompt (replace `{'URL/IP/DOMAIN'}` with an authorized target) |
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
  - `INSTALL_ORIGIN_IP_TOOLS=1` *(default `0`)*: `zano-cfleak`, `cloudrip`, `cloakquest3r`, `origin-ip-bypass`
  - `INCLUDE_BBOT=1` *(default `0`)*: `bbot`
  - `REQUIRE_TOOL_SHA256=1` *(default `0`)*: fail closed if any enabled optional tool download lacks a SHA-256 pin
- **Assets**: `nuclei-templates`, `sqlmap`, [`wordlists/`](wordlists/) (**5,123** priority-ordered curated entries / 47.5 KB across `common.txt`, `api.txt`, `subdomains.txt`, `params.txt`, exposed via `WORDLISTS_DIR` & `FFUF_WORDLISTS_DIR`, plus `fetch-seclists.sh` with `--verify-local`, `--only`, `--refresh`, and `--clean-cache`), and [`Memory-Research-Autumn/AI-memory.md`](Memory-Research-Autumn/AI-memory.md) (read-only reference index mounted at `/opt/knowledge/AI-memory.md:ro`).

### 42 skills ([`skills/`](skills/))

`api-recon`, `api-security`, `auth-oauth-sso-audit`, `bbot-recon`, `cicd-pipeline-audit`,
`cloud-storage-exposure`, `cms-framework-audit`, `codeaudit`, `cors-csp-audit`, `dns-audit`,
`edr-bypass-re`, `executive-reporting`, `finding-evidence`, `ghidra`, `graphql-jwt-audit`,
`gsc-sast`, `iac-cloud-posture`, `kubernetes-container-audit`, `mobile-api-audit`,
`network-service-recon`, `nuclei-scan`, `origin-ip-reveal`, `patch-diff`, `playwright-cli`,
`purple-team-validation`, `rea`, `red-team-planner`, `scopesentry`, `secrets-hygiene`,
`supply-chain-sbom`, `third-party-code-review`, `waf-cdn-hygiene`, `web-app-testing`,
`web-content-discovery`, `websocket-grpc-audit`, `web-tls-headers`.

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
- **Defensive Brain KB, Structured Brainstorming & 10-Domain Hardening** (`source-artex/brain/`,
  `source-artex/hardening/`, `source-artex/eval/`, `policies/hardening/`):
  full-text KB search, deterministic Autumn asset/advisory correlation, ranked `planning_hypotheses`
  across 5 layers (`dns`, `firewall`, `db`, `process`, `files`), human-gated `knowledge_proposals`,
  task-scoped hardening drift (`?task_id=`), and read-only 5-layer Surface & Exposure Map
  (`GET /api/tasks/{id}/surface`).
- **7 methodology playbooks** (`GET /api/playbooks`, `source-artex/server/playbooks.go`):
  `web_wstg`, `api_top10`, `external_asm`, `cloud_iac_k8s`, `whitebox_supply_chain`,
  `full_enterprise_swarm`, `cve_vuln_intel_lifecycle`.
- **`ingest_scan_output` (11 formats)** (`source-artex/ingest/ingest.go`):
  `nuclei-jsonl`, `ffuf-json`, `httpx-jsonl`, `nmap-xml`, `subfinder-jsonl`, `dnsx-jsonl`,
  `trivy-json`, `syft-cyclonedx`, `gitleaks-json`, `semgrep-json`, `sarif`.
- **Task-scoped Authorization & RoE** (`GET /api/tasks/{id}/roe`, `PUT /api/tasks/{id}/roe`,
  `source-artex/server/roe_api.go`): manages client/auth-ref/profile and explicit allowlist entries
  with audit logging.
- **Proof quality, hardening scorecard & report snapshots** (`source-artex/db/proof_quality.go`,
  `source-artex/report/hardening.go`, `source-artex/server/task_reports_api.go`,
  `source-artex/server/finding_traffic_export.go`):
  - Grades each finding's proof as `strong`, `moderate`, or `weak` and computes a deterministic
    SHA-256 proof digest (`ComputeProofHash`).
  - Computes a 10-domain `0–100` hardening baseline scorecard (`BuildHardeningScorecard`).
  - Task report APIs: `GET /api/tasks/{id}/reports`, `POST /api/tasks/{id}/reports/generate`, and
    `GET /api/tasks/{id}/reports/{rid}/download` supporting `html`, `md`/`markdown`, `sarif`
    (SARIF 2.1.0), `json`, `csv`, and `md-zip` (with `PROOF_MANIFEST.txt`).
  - Findings export endpoint: `GET /api/exploration/findings/export`.
- **Multi-LLM failover chain**: configure profiles in **System → LLM** and assign an ordered
  `llm_profile_ids` chain per task via `PUT /api/tasks/{id}/llm` (`GET /api/tasks/{id}/llm/resolution`
  inspects resolution).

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
| `COMPOSE_PROFILES` | *(blank in `.env.example`)* | Comma-separated profiles (`browser,scopesentry`, optional `scan`, `lab`) |
| `ARTEX_VERSION` | `0.3.15-unified` | Image tag for `artex-unified` |
| `ARTEX_BIND_ADDR` | `127.0.0.1` | Host bind address for ports `8787` and `8082` |
| `TIMEZONE` | `Asia/Manila` | Timezone for ScopeSentry services |
| `POSTGRES_USER` / `POSTGRES_DB` / `POSTGRES_PASSWORD` | `artex` / `artex` / *(required)* | Bundled PostgreSQL credentials |
| `ARTEX_PG_DSN` or `ARTEX_PG_HOST`/`PORT`/`USER`/`PASSWORD`/`DBNAME`/`SSLMODE` | *(set by Compose)* | External or custom PostgreSQL connection (`ARTEX_PG_DSN` overrides parts) |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | *(empty)* | Fallback env API keys (configure UI profiles in **System → LLM**) |
| `ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY` | *(empty)* | Optional LLM provider, model, endpoint, and proxy overrides (`ARTEX_LLM_STREAM=0` disables streaming) |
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
| `ARTEX_POLICIES_DIR` | `/app/policies/hardening` | Directory of declarative 10-domain hardening YAML policy packs |
| `ARTEX_CONFIG` / `ARTEX_SKILL_DIR` | *(defaults)* | Optional config JSON path and skills directory overrides |
| `MONGO_INITDB_ROOT_USERNAME` / `MONGO_INITDB_ROOT_PASSWORD` / `REDIS_PASSWORD` | `admin` / *(required)* / *(required)* | ScopeSentry MongoDB and Redis credentials |

---

## Operations

All root helper scripts live in `scripts/` (root `update.sh`, `start.sh`, `install.sh`, and
`backup.sh` are not used in the unified stack):

| Command | What it does |
| :--- | :--- |
| [`./scripts/ops.sh`](scripts/ops.sh) `doctor` | Checks `.env`/`data/keys` perms, skills count, Compose configs (incl. `lab`), containers, `artex` UID/`jwt.key`, MCP rows, UI HTTP codes (`:8787`, `:8082`), and runs `validate.sh` |
| [`./scripts/ops.sh`](scripts/ops.sh) `backup` | Saves verified backups of `artex-postgres`, `./data/keys/`, `./data/artex/` (`--no-artex-data` skips), and running `scopesentry-mongodb` into `./backups/` (`--keep N` rotates) |
| [`./scripts/swarm-smoke.sh`](scripts/swarm-smoke.sh) | Verifies all active stack containers are healthy, `artex` `uid=10001` + `jwt.key`, UIs (`:8787`, `:8082`), internal MCPs, `≥ 36` skills, all 15 seeded Swarm agents, `artex-toolcheck`, and optional `artex-lab-target` |
| [`./scripts/stage-tools.sh`](scripts/stage-tools.sh) | Compiles `source-artex/` and stages Linux binaries, `nuclei-templates`, and `sqlmap` into `.docker-staging/` (`--with-frontend`, `--binary-only`) |
| [`./scripts/validate.sh`](scripts/validate.sh) | Validates shell syntax (incl. `swarm-smoke.sh`), all 36 `SKILL.md` frontmatters, wordlist hygiene, root doc links (incl. `Prompt.md`, `full-clean.md`, `wordlists/README.md`), git hygiene, and unified + `lab` + legacy Compose files |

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
    UI["Dashboard · Tasks · Assets · Coverage · Traffic · Reports · Settings"]
  end
  subgraph SRV["server (Go 1.26.3 net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["Swarm engine (waves 0–6)"]
    MGR["Manager  task / engine / store lifecycle"]
  end
  subgraph AG["agent"]
    GO["goals · playbooks"]
    PL["planner"]
    WK["15 Swarm specialist workers"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL 16"]
    AGRAPH["Asset graph  assets / companies / task_roe"]
    EGRAPH["Exploration graph  nodes / anchors / reports"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Recording MITM proxy (:8788)"]
    GUARD["guard / redact / intercept"]
    ING["ingest_scan_output (11 formats)"]
    EXT["MCP (browser, ScopeSentry) · 36 skills · report"]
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

- **Runtime hardening:** `artex` runs as non-root `UID/GID 10001` with `no-new-privileges:true`;
  `playwright-mcp` also sets `no-new-privileges:true`.
- **Loopback by default:** ports `8787`, `8788`, and `8082` bind to `127.0.0.1` unless `ARTEX_BIND_ADDR` is changed.
- **Persistent keys & `.env` hygiene:** keep `.env` at `chmod 600` and `./data/keys/` at `chmod 700`.
- **Prompt-injection & secret guards:** `ARTEX_UNTRUSTED_BOUNDARY=1` frames tool output as untrusted data; `ARTEX_REDACT_SECRETS=1` masks credentials in reports and notifications.
- **Isolated lab overlay:** `artex-lab-internal` in [`docker-compose.lab.yml`](docker-compose.lab.yml) / [`docker-compose.yml`](docker-compose.yml) sets `internal: true` (zero internet egress).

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

[GitHub](https://github.com/willygailo) · [Facebook](https://web.facebook.com/https.willy.jr.carnasa.gailo2026.2027) · [MAINTAINER.md](MAINTAINER.md)

</div>
