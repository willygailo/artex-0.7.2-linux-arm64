# ARTEX Full-System Docker Architecture (ASCII Edition)

Complete end-to-end ASCII diagrams showing how **ARTEX Unified (`0.3.15-unified`)**
runs on Docker — from operator login, internal Go subsystems, 17 Swarm workers,
dual graphs, and sidecar MCPs down to isolated Docker networks, mounts, and
security overlays (matching [`docker-compose.yml`](docker-compose.yml)).

---

## 1. Full Docker Network & Container Topology

```text
+======================================================================================+
|                        HOST MACHINE (127.0.0.1 loopback default)                     |
|                                                                                      |
|   [Operator Browser / CLI]         [External Cloud / Internet]                       |
|     |          |         |           ^               ^               ^               |
|     | :8787    | :8788   | :8082     | LLM APIs      | CVE Feeds     | Authorized    |
|     | UI/API   | MITM    | ScopeS.   | Anthropic/    | NVD/CVE.org/  | Target Only   |
|     | SSE      | Proxy   | Web UI    | OpenAI/Ollama | KEV/OSV/GHSA/ | (ScopeGuard + |
|     |          |         |           |               | EPSS          |  task_roe)    |
+=====|==========|=========|===========|===============|===============|===============+
      |          |         |           |               |               |
      v          v         |           | (allowlist)   | (allowlist)   | (via :8788)
+--------------------------------------------------------------------------------------+
|  NETWORK: artex-edge-net  (driver: bridge)                                           |
|                                                                                      |
|  +-------------------------------------------+   +--------------------------------+  |
|  | CONTAINER: artex                          |   | CONTAINER: egress-proxy        |  |
|  | image : artex-unified:0.3.15-unified      |   | profile: egress (optional)     |  |
|  | user  : 10001:10001  read_only: true      |-->| image  : ubuntu/squid:6.10...  |  |
|  | flags : init:true, cap_drop:ALL, seccomp  |   | port   : :3128 (internal)      |  |
|  | mem   : 2048m   pids_limit: 512           |   | conf   : allowlist.conf (:ro)  |  |
|  | ports : 127.0.0.1:8787 -> :8787           |   | blocks : private/link-local/   |  |
|  |         127.0.0.1:8788 -> :8788           |   |          0.0.0.0/8, 240.0.0.0/4|  |
|  |         /metrics (loopback or ENV=1)      |   +--------------------------------+  |
|  +-----+-----------------------------+-------+                                       |
|        |                             |                                               |
|        | http://playwright-mcp:      | http://scope-sentry:                          |
|        | 8931/mcp                    | 8082/mcp                                      |
|        v                             v                                               |
|  +-------------------------------+  +---------------------------------------------+  |
|  | CONTAINER: artex-playwright-  |  | CONTAINER: scope-sentry                     |  |
|  | mcp       [profile: browser]  |  | [profile: scopesentry]                      |  |
|  | user  : 10002:10002  ro:true  |  | image : autumn27/scopesentry (pin in .env)  |  |
|  | mem   : 1536m  shm: 256m      |  | mem   : 384m   cap_drop: ALL                |  |
|  | port  : :8931/mcp (internal)  |  | ports : 127.0.0.1:8082 -> :8082             |  |
|  +-------------------------------+  +----------------------+----------------------+  |
+--------|---------------------------------------------------|-------------------------+
         |                                                   |
         | postgres:5432                                     | :27017 / :6379
         v                                                   v
+--------------------------------------+  +--------------------------------------------+
| NETWORK: artex-db-net                |  | NETWORK: scopesentry-data-net              |
| (internal: true — NO INTERNET)       |  | (internal: true — NO INTERNET)             |
|                                      |  |                                            |
| +----------------------------------+ |  | +----------------------------------------+ |
| | CONTAINER: artex-postgres        | |  | | CONTAINER: scopesentry-mongodb         | |
| | image : postgres:16-alpine       | |  | | image : mongo:7.0.28 (@sha256 pinned)  | |
| |         (@sha256 digest-pinned)  | |  | | port  : :27017  mem: 512m  cap_drop    | |
| | mem   : 1024m  pids_limit: 256   | |  | +----------------------------------------+ |
| | port  : :5432 (internal only)    | |  |                                            |
| | vol   : artex_pgdata (rw)        | |  | +----------------------------------------+ |
| +----------------------------------+ |  | | CONTAINER: scopesentry-redis           | |
+--------------------------------------+  | | image : redis:7.0.11 (@sha256 pinned)  | |
                                          | | port  : :6379   mem: 128m  stdin pass  | |
+--------------------------------------+  | +----------------------------------------+ |
| NETWORK: artex-lab-internal          |  |                                            |
| (internal: true — ZERO EGRESS)       |  | +----------------------------------------+ |
|                                      |  | | CONTAINER: scopesentry-scan            | |
| +----------------------------------+ |  | | [profile: scan] (optional)             | |
| | CONTAINER: artex-lab-target      | |  | | mem   : 1024m  core: 0  cap_drop: ALL  | |
| | [profile: lab] (optional)        | |  | | connects to mongo + redis only         | |
| | image : nginx:1.27-alpine        | |  | +----------------------------------------+ |
| | port  : :80 (no host bind)       | |  +--------------------------------------------+
| +----------------------------------+ |
| Note: attach artex to this network   |
| via -f docker-compose.lab.yml        |
+--------------------------------------+
```

---

## 2. Inside the `artex` Container (Go Backend + Embedded UI + Tools)

```text
+======================================================================================+
|                           CONTAINER: artex (UID 10001)                               |
|                                                                                      |
|  +--------------------------------------------------------------------------------+  |
|  | EMBEDDED FRONTEND (Next.js ^16.2.9 via go:embed, served on :8787)              |  |
|  | Dashboard | Tasks | Surface Map (AssetGroup) | Assets | Brain KB | Eval Loop   |  |
|  | Hardening | CVE Intel | SBOM | Traffic | Intercept | Chat | Reports | Logs     |  |
|  +---------------------------------------+----------------------------------------+  |
|                                          | REST /api/*  &  SSE (?ticket=60s)         |
|                                          v                                           |
|  +--------------------------------------------------------------------------------+  |
|  | HTTP SERVER & SECURITY MIDDLEWARE (source-artex/server/)                       |  |
|  |  - auth.go    : JWT (HS256) + revoked_jwts + token_version + approval_users    |  |
|  |  - requireRole: admin | operator | approver | viewer                           |  |
|  |  - sse-ticket : POST /api/auth/sse-ticket (single-use, 60s expiry)             |  |
|  |  - roe_api.go : GET/PUT /roe, POST /roe/revoke, ARTEX_STRICT_RBAC (approver!=) |  |
|  |  - preflight  : Smart Target Drop + scope/RoE check before launch              |  |
|  |  - metrics.go : GET /metrics (Prometheus, loopback or ARTEX_METRICS_ENABLED=1) |  |
|  +---------------------------------------+----------------------------------------+  |
|                                          |                                           |
|                                          v                                           |
|  +----------------------------+    +----------------------------------------------+  |
|  | MANAGER & SWARM ENGINE     |    | SUPPORTING SUBSYSTEMS                        |  |
|  | (waves 0-6, depends_on)    |    |  - guard/     : ScopeGuard, Secret Redact,   |  |
|  |                            |    |                 RotatingAuditWriter (25Mx5)  |  |
|  |  1. goals                  |    |  - intercept/ : HITL rules, judge fail=ask   |  |
|  |  2. planner <--> Brain KB  |<-->|  - brain/     : KB, hypotheses, proposals    |  |
|  |  3. mainagent (HITL chat)  |    |  - cveintel/  : NVD/CVE.org/KEV/OSV/GHSA/EPSS|  |
|  |  4. 17 Specialist Workers  |    |                 (honors ARTEX_LLM_PROXY)     |  |
|  |     (SetRoleLLMResolver)   |    |  - hardening/ : 13 YAML policy packs         |  |
|  +-------------+--------------+    |  - surface/   : 5-layer + AssetGroup rollups |  |
|                |                   |  - ingest/    : 19 scan output parsers       |  |
|                |                   |  - report/    : html/md/md-zip/json/csv/     |  |
|                |                   |                 SARIF (partialFingerprints)  |  |
|                v                   |  - notify/    : SMTP/webhook (redacted)      |  |
|  +----------------------------+    +----------------------------------------------+  |
|  | CLI TOOLCHAIN + MCP CLIENT |                                                      |
|  |  43 core tools + optional  |-----> [playwright-mcp:8931/mcp]                      |
|  |  Tier B/C packs (SHA-256)  |-----> [scope-sentry:8082/mcp]                        |
|  +-------------+--------------+                                                      |
|                | HTTP/HTTPS                                                          |
|                v                                                                     |
|  +--------------------------------------------------------------------------------+  |
|  | RECORDING MITM PROXY (:8788, source-artex/traffic/)                            |  |
|  |  - Captures exact raw req/resp + traffic_id -> content-addressed dumps         |  |
|  |  - Enforces ScopeGuard allowlist + ARTEX_UNTRUSTED_BOUNDARY + REDACT_SECRETS   |  |
|  |  - Saves dumps into /app/data (0o700) + logs security events to audit.jsonl    |  |
|  +---------------------------------------+----------------------------------------+  |
+==========================================|===========================================+
                                           |
                                           v
                                  [Authorized Target]
```

---

## 3. End-to-End Task Execution Flow (Wave 0 -> Wave 6)

```text
  [1. Operator]
        |  Login (POST /api/auth/login -> JWT w/ role & token_version)
        |  Preflight Target + Save task_roe (audited in roe_audit_log)
        |  POST /api/auth/sse-ticket (60s single-use) -> open SSE stream
        v
  [2. Wave 0 — Preflight & Brain]
        |  Planner checks ScopeGuard, task_roe, MCPs, artex-toolcheck
        |  Queries Brain KB + 13 hardening packs -> record_hypotheses
        |  (5 layers: dns | firewall | db | process | files)
        v
  [3. Waves 1-4 — Parallel Specialist Workers (17 roles)]
        |  osint_scope / recon -> service -> cloud / iac_k8s
        |  webapp / cms / auth_sso / realtime_api / browser (playwright-mcp)
        |  nuclei / secrets / sast (+ sbom_ingest / sbom_diff)
        |     |
        |     +--> Heavy JSON/XML saved relative -> ingest_scan_output (19 formats)
        |     +--> All HTTP checks routed via :8788 MITM Proxy -> traffic_id
        |     +--> Untrusted output wrapped (ARTEX_UNTRUSTED_BOUNDARY=1)
        |     +--> Secrets masked (ARTEX_REDACT_SECRETS=1)
        v
  [4. Wave 4.5 — cve_intel_worker]
        |  NVD / CVE.org / CISA KEV / OSV.dev / GHSA / FIRST EPSS
        |  (via ARTEX_LLM_PROXY -> egress-proxy:3128 when egress profile enabled)
        |  Matches 53 CPE entries -> Autumn Risk P0-P4 scoring
        v
  [5. Wave 5 — verifier_worker + Proof Quality]
        |  Independent non-destructive repro + bind_finding_traffic (exact bytes)
        |  verify_finding -> Proof Grade: strong | moderate | weak
        |  ComputeProofHash (SHA-256) + deduplicate per (task_id, fingerprint)
        v
  [6. Wave 6 — purple_team_worker & remediation_worker]
        |  DisableBash: true (read/write graph only, zero active probing)
        |  Maps CWE / OWASP / CVSS / ATT&CK / SIEM detection rules / patches
        |  Generates immutable report snapshot (findings_json / csv_body)
        v
  [7. Outputs & Storage]
        |  PostgreSQL (artex_pgdata) : dual graphs, hypotheses, AssetGroups,
        |                              findings, reports, revoked_jwts, roe_audit_log
        |  /app/data/audit.jsonl     : rotating JSONL audit trail (25 MiB x 5, 0600)
        |  Exports                   : HTML | MD | MD-ZIP | JSON | CSV | SARIF 2.1.0
```

---

## 4. Storage, Mounts & Persistence Map

```text
  HOST PATH / VOLUME                        CONTAINER               MOUNT PATH                 MODE
  ----------------------------------------------------------------------------------------------------
  [named vol] artex_pgdata        --------> artex-postgres          /var/lib/postgresql/data   rw
  ./data/artex                    --------> artex                   /app/data                  rw
    (workspace, traffic dumps, audit.jsonl)
  ./data/keys                     --------> artex                   /app/keys                  rw
    (jwt.key — kept outside browsable workspace)
  ./skills                        --------> artex                   /app/skills                ro
    (44 host dirs; edr-bypass-re excluded from image builds via .dockerignore)
  ./policies                      --------> artex                   /app/policies              ro
    (15 hardening YAML policy packs incl. linux-host-ssh, reverse-proxy-edge)
  ./wordlists                     --------> artex                   /opt/wordlists             ro
    (5,123 curated entries + 53 CPE mappings)
  ./Memory-Research-Autumn/       --------> artex                   /opt/knowledge/
    AI-memory.md                                                      AI-memory.md             ro
    knowledge/ (12 curated packs, manifest allowlist -> kb_documents) knowledge/               ro
    (raw [0-9]* files are quarantined — NOT mounted, NOT indexed)
  ./deploy/egress/allowlist.conf  --------> artex-egress-proxy      /etc/squid/squid.conf      ro
  ./data/scopesentry/mongodb      --------> scopesentry-mongodb     /data/db                   rw
  ./data/scopesentry/redis        --------> scopesentry-redis       /data                      rw
  ./data/scopesentry/{files,      --------> scope-sentry            /opt/ScopeSentry/{files,   rw
    images,uploads}                                                   images,uploads}
  ./data/scopesentry/{scan-ext,   --------> scopesentry-scan        /apps/{ext,plugin}         rw
    scan-plugin}
  tmpfs (/tmp, /home/artex)       --------> artex                   memory-backed (ephemeral)  rw
  tmpfs (/tmp, /home/pwuser)      --------> artex-playwright-mcp    memory-backed (ephemeral)  rw
```

---

## 5. Defense-in-Depth Security Layers

```text
  +-----------------------------------------------------------------------------+
  | Layer 1: Network   | artex-db-net & scopesentry-data-net internal:true      |
  |                    | artex-lab-internal zero egress; 127.0.0.1 port binds   |
  |                    | Optional Squid egress-proxy allowlist.conf             |
  +-----------------------------------------------------------------------------+
  | Layer 2: Container | Non-root UID 10001 (artex) / 10002 (playwright-mcp)    |
  |                    | read_only:true, init:true, cap_drop:ALL, pids_limit    |
  |                    | no-new-privileges:true, bounded tmpfs, digest pins     |
  +-----------------------------------------------------------------------------+
  | Layer 3: Kernel    | seccomp: deploy/seccomp/artex-default.json             |
  |                    |   (blocks io_uring_*, fs*, pidfd_getfd, memfd_secret)  |
  |                    | Optional AppArmor: docker-compose.apparmor.yml         |
  |                    | Optional gVisor  : docker-compose.gvisor.yml (runsc)   |
  +-----------------------------------------------------------------------------+
  | Layer 4: Auth/RBAC | Persistent revoked_jwts + token_version invalidation   |
  |                    | Single-use 60s sse-ticket, admin-only password change  |
  |                    | Optional approval_users & ARTEX_STRICT_RBAC=1          |
  +-----------------------------------------------------------------------------+
  | Layer 5: App Guard | ScopeGuard + task_roe + POST /roe/revoke + HITL ask    |
  |                    | ARTEX_UNTRUSTED_BOUNDARY=1, ARTEX_REDACT_SECRETS=1     |
  |                    | Rotating 0600 audit.jsonl (25 MiB x 5), CWE-1236 CSV   |
  |                    | Quarantined: nukerat-1.11.1/ & skills/edr-bypass-re/   |
  +-----------------------------------------------------------------------------+
```

---

## 6. 17 Swarm Specialist Workers (Dispatched by Planner)

```text
  Wave 0 (Preflight)     : planner (Brain KB + 13 hardening packs + hypotheses)
  Wave 1 (Discovery)     : osint_scope_worker, recon_worker
  Wave 2 (Net/Edge/IaC)  : service_worker, cloud_worker, iac_k8s_worker
  Wave 3 (Web/API/Auth)  : webapp_worker, cms_worker, auth_sso_worker,
                           realtime_api_worker, browser_worker
  Wave 4 (Scan/Secrets)  : nuclei_worker, secrets_worker, sast_worker
  Wave 4.5 (CVE Intel)   : cve_intel_worker
  Wave 5 (Verification)  : verifier_worker (independent proof + traffic binding)
  Wave 6 (Post-Check)    : purple_team_worker [DisableBash], remediation_worker [DisableBash]
```

---

## 7. Quick Start Commands

```bash
# Core stack (artex + postgres)
docker compose up -d

# Full standard stack (+ playwright-mcp + scopesentry)
docker compose --profile browser --profile scopesentry up -d

# With Squid allowlist egress proxy (set ARTEX_LLM_PROXY=http://egress-proxy:3128)
docker compose --profile browser --profile scopesentry --profile egress up -d

# With isolated zero-egress lab target
docker compose -f docker-compose.yml -f docker-compose.lab.yml --profile lab up -d

# With AppArmor overlay (after scripts/load-apparmor.sh)
docker compose -f docker-compose.yml -f docker-compose.apparmor.yml --profile browser up -d

# Optional Local AI LLM (Ollama, 15 GiB RAM cap, OLLAMA_NUM_PARALLEL=1, zero egress)
docker compose -f docker-compose.yml -f docker-compose.local-llm.yml --profile local-llm up -d
# Optional GPU: add -f docker-compose.local-llm.nvidia.yml OR -f docker-compose.local-llm.rocm.yml

# Optional Caddy auto-TLS + unbuffered SSE reverse proxy (/metrics blocked externally)
docker compose -f docker-compose.yml -f docker-compose.tls.yml --profile tls up -d

# Optional Prometheus + Grafana observability stack (loopback only)
ARTEX_METRICS_ENABLED=1 docker compose -f docker-compose.yml -f docker-compose.observability.yml --profile observability up -d

# Linux boot service: deploy/systemd/artex.service
# Offline CISA KEV import: ./scripts/cve-offline-sync.sh import <kev.json> kev

# With gVisor sandbox overlay (requires runsc runtime)
docker compose -f docker-compose.yml -f docker-compose.gvisor.yml --profile browser up -d
```

See [README.md](README.md) and [Docker-Run.md](Docker-Run.md) for setup, backup, and smoke tests.
