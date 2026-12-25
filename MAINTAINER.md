<div align="center">

# 👨‍💻 Maintainer

<a href="https://github.com/willygailo">
  <img src="https://github.com/willygailo.png?size=150" width="150" height="150" alt="willygailo GitHub Avatar" style="border-radius: 50%;" />
</a>

## **[@willygailo](https://github.com/willygailo)**

🛠️ **Stack & Packaging Maintainer** · 🐞 **Bug Fixes & Stability** · 🧠 **Skills & Prompt Library** · 🔐 **Authorized Security Workflows**

[![GitHub Profile](https://img.shields.io/badge/GitHub-willygailo-181717?style=for-the-badge&logo=github)](https://github.com/willygailo)
[![Facebook](https://img.shields.io/badge/Facebook-willy.jr.carnasa.gailo-1877F2?style=for-the-badge&logo=facebook&logoColor=white)](https://web.facebook.com/https.willy.jr.carnasa.gailo2026.2027)
[![Releases](https://img.shields.io/badge/Releases-artex--0.7.2--linux--arm64-0969DA?style=for-the-badge&logo=github)](https://github.com/willygailo/artex-0.7.2-linux-arm64/releases)
[![Issues](https://img.shields.io/badge/Issues-Report%20Bug-D73A4A?style=for-the-badge&logo=github)](https://github.com/willygailo/artex-0.7.2-linux-arm64/issues)

</div>

---

## 🙌 About This Maintainership

This distribution of **ARTEX** is actively maintained by **[@willygailo](https://github.com/willygailo)** as a **unified, self-contained Docker build (`0.3.15-unified`)** built directly from [`source-artex/`](source-artex/) — bundling the Go `1.26.3` backend, embedded Next.js `^16.2.9` UI, non-root `UID 10001` runtime, persistent `jwt.key` storage, Go hardening & redaction guards, LLM timeouts, **17 Swarm specialist workers**, **7 methodology playbooks**, `ingest_scan_output`, task-scoped RoE, proof quality grading & **10-domain hardening scorecard**, **Defensive Brain KB + Hypotheses**, **5-layer read-only Surface & Exposure Map**, **Smart Target Drop preflight**, **43 core CLI tools** (+ optional build packs), `nuclei-templates`, `sqlmap`, **5,123 curated wordlist entries** (`wordlists/`), **42 assessment skills**, **10 YAML hardening policy packs** (`policies/hardening/`), and optional **Playwright Browser MCP**, **ScopeSentry**, `scan`, and isolated `lab` Compose profiles. Legacy prebuilt GHCR configs remain preserved under [`artex-docker/`](artex-docker/) and [`scopesentry-docker/`](scopesentry-docker/).

From packaging and troubleshooting Compose deployments, tuning memory limits and volume mounts, fixing configuration edge cases, building the authorized prompt library, to curating and validating custom skills — every update focuses on keeping this setup dependable for real-world, authorized security assessment workflows.

---

## 🧩 Maintained Components

| Component | Path | What Is Maintained |
| :--- | :--- | :--- |
| **Unified Root Stack (`0.3.15-unified`)** | [`docker-compose.yml`](docker-compose.yml), [`docker-compose.lab.yml`](docker-compose.lab.yml), [`.env.example`](.env.example), [`source-artex/Dockerfile`](source-artex/Dockerfile), [`source-artex/Dockerfile.from-source`](source-artex/Dockerfile.from-source) | Single self-contained non-root (`UID 10001`) build from `source-artex/` with persistent `./data/keys/jwt.key`, zero `ghcr.io/baarai/*` dependency, `WORDLISTS_DIR`/`FFUF_WORDLISTS_DIR`, `REQUIRE_TOOL_SHA256` strict mode, and `browser`, `scopesentry`, `scan`, and isolated `lab` profiles |
| **Swarm, Brain, Surface, Playbooks & Reporting** | [`source-artex/agent/swarm_roles.go`](source-artex/agent/swarm_roles.go), [`source-artex/server/preflight.go`](source-artex/server/preflight.go), [`source-artex/brain/hypotheses.go`](source-artex/brain/hypotheses.go), [`source-artex/surface/layers.go`](source-artex/surface/layers.go), [`source-artex/server/playbooks.go`](source-artex/server/playbooks.go), [`source-artex/ingest/ingest.go`](source-artex/ingest/ingest.go), [`source-artex/server/roe_api.go`](source-artex/server/roe_api.go), [`source-artex/db/proof_quality.go`](source-artex/db/proof_quality.go), [`source-artex/report/hardening.go`](source-artex/report/hardening.go), [`source-artex/server/task_reports_api.go`](source-artex/server/task_reports_api.go) | 17 Swarm specialist workers (dynamic `add_intent` role enum + Agent→Skill matrix), Smart Target Drop preflight (`POST /api/tasks/preflight`), Defensive Brain KB & structured hypotheses, 5-layer read-only Surface & Exposure Map, 7 playbooks, `ingest_scan_output`, task-scoped RoE, SHA-256 proof quality grading, 10-domain hardening scorecard & task-scoped drift, and live/interim report snapshots |
| **Go Hardening & Env Controls** | [`source-artex/agent/hardening.go`](source-artex/agent/hardening.go), [`source-artex/guard/redact.go`](source-artex/guard/redact.go), [`source-artex/agent/provider.go`](source-artex/agent/provider.go), [`source-artex/config/config.go`](source-artex/config/config.go), [`source-artex/server/server.go`](source-artex/server/server.go) | Nonce-based prompt-injection boundary, secret redaction (`ARTEX_REDACT_SECRETS=1`), fail-loop & anti-poll guards, noise profile/UA directives, turn-budget fallbacks, LLM stall timeouts, URL-safe `ARTEX_PG_*` DSN assembly, and `ARTEX_JWT_KEY_DIR` |
| **Offline Staging Helper** | [`scripts/stage-tools.sh`](scripts/stage-tools.sh) | Reproducibly compiles `source-artex/` and stages local Linux recon binaries, `nuclei-templates`, and `sqlmap` into gitignored `.docker-staging/` |
| **Standalone Playwright MCP** | [`Dockerfile.playwright-mcp`](Dockerfile.playwright-mcp) | Internal-only headless Chromium HTTP sidecar (`http://playwright-mcp:8931/mcp`, `--profile browser`) with zero `ghcr.io/baarai/artex` dependency |
| **Legacy GHCR Stack (Preserved)** | [`artex-docker/`](artex-docker/), [`scopesentry-docker/`](scopesentry-docker/) | Archived prebuilt GHCR overlays and companion ScopeSentry configs kept intact as reference |
| **Skills Library (42 Skills)** | [`skills/`](skills/) | 42 YAML-validated authorized security assessment skills covering web, API, auth/SSO, cloud/IaC/K8s, supply-chain/SBOM, CVE intel, SAST, browser, realtime, purple-team, remediation, and reporting |
| **Bundled Wordlists (5,123 Entries)** | [`wordlists/`](wordlists/) | Priority-ordered `common.txt`, `api.txt`, `subdomains.txt`, `params.txt` (~47.5 KB) plus SHA-256-pinned `fetch-seclists.sh` (`--verify-local`, `--only`, `--refresh`, `--clean-cache`) |
| **Built-In Assessment Playbooks** | [`README.md#swarm-playbooks--reporting`](README.md#swarm-playbooks--reporting) | 8 built-in authorized methodologies served via `GET /api/playbooks` (incl. `authorized_lifecycle_v2` & `cve_vuln_intel_lifecycle`; replaces removed `Prompt.md`) |
| **Local Ops & Smoke Scripts** | [`scripts/ops.sh`](scripts/ops.sh), [`scripts/swarm-smoke.sh`](scripts/swarm-smoke.sh) | Local-only `backup` (`artex-postgres`, `./data/keys/`, `./data/artex/`, ScopeSentry MongoDB, `--no-artex-data`, `--keep N`), `doctor` (Compose incl. `lab`, perms, `jwt.key`, MCPs), and full-stack smoke test |
| **Validation & CI** | [`scripts/validate.sh`](scripts/validate.sh), [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Automated shell syntax, 36 skills YAML, wordlist hygiene, doc links (`Prompt.md`, `full-clean.md`, `wordlists/README.md`), git hygiene, Compose validation (incl. `lab`), Go unit tests (`./ingest`, `./evidence`, `./db`, etc.), and frontend TypeScript + advisory Biome check |
| **Documentation** | [`README.md`](README.md), [`W-Instalition.md`](W-Instalition.md), [`Docker-Run.md`](Docker-Run.md), [`full-clean.md`](full-clean.md) | Unified overview, streamlined one-shot install/setup, 3-command run/check/stop guide, and 1-command ARTEX-only clean wipe |

---

## 🛠️ Stability & Maintenance Standards

Every release and fix follows these practices:

- **Self-contained local builds:** All builds, backups, and health checks stay local (`scripts/stage-tools.sh`, `scripts/ops.sh`, `source-artex/Dockerfile`) with zero upstream GHCR updater scripts.
- **Secret & data hygiene:** `.env`, `keys/`, `data/`, `backups/`, and imported plugin archives (`W-skills.zip`, `scopesentry-docker/plugins/`) stay strictly git-ignored and excluded from release archives.
- **Verified skills & configs:** All `skills/*/SKILL.md` files pass YAML frontmatter/name checks, and layered Docker Compose configs are checked with `docker compose ... config --quiet`.
- **Release integrity:** Release archives are built cleanly via `git archive` and published with a matching `SHA256SUMS` file.
- **Tag separation:** Fork/tooling releases use suffixed tags (e.g., `v0.7.2-tools.1`) so they never collide with upstream ARTEX versions (`v0.7.3+`).
- **Authorized use only:** All skills, templates, and staged plugins prioritize non-destructive, scope-gated, evidence-backed workflows.

---

## 🚀 Notable Releases

| Tag / Milestone | Highlights |
| :--- | :--- |
| **`0.3.15-unified` (local `main`)** | Unified self-contained Docker build from `source-artex/`, non-root `UID 10001`, persistent `./data/keys/jwt.key`, 15 Swarm specialist workers, 6 methodology playbooks, 11-format `ingest_scan_output`, task-scoped RoE, proof quality & hardening scorecard, 43 core CLI tools (+ optional packs with `REQUIRE_TOOL_SHA256`), 36 validated skills, 5,123 curated wordlist entries (`fetch-seclists.sh --verify-local`), hardened `ops.sh`/`swarm-smoke.sh`/`validate.sh`, streamlined docs (`W-Instalition.md`, `Docker-Run.md`, `full-clean.md`), and CI Go + Biome checks |
| **[`v0.7.2-tools.1`](https://github.com/willygailo/artex-0.7.2-linux-arm64/releases/tag/v0.7.2-tools.1)** | Added 7 new security-audit skills (21 total), optional `Dockerfile.worker` + `docker-compose.worker-tools.yml`, `prompt.md` library (`#0`–`#24`), ScopeSentry plugin staging mounts, and updated docs |
| **[`v0.7.2`](https://github.com/willygailo/artex-0.7.2-linux-arm64/releases/tag/v0.7.2)** | Initial stable packaged release: ARTEX `0.7.2` + Playwright MCP + ScopeSentry Docker setup, `update.sh`, `W-Instalition.md`, and `SHA256SUMS` |

---

## 🐛 Bug Reports & Contact

Found a bug, broken config, or want to suggest a skill or tool improvement?

- **Issues & Bug Reports:** [github.com/willygailo/artex-0.7.2-linux-arm64/issues](https://github.com/willygailo/artex-0.7.2-linux-arm64/issues)
- **GitHub:** [https://github.com/willygailo](https://github.com/willygailo)
- **Facebook:** [https://web.facebook.com/https.willy.jr.carnasa.gailo2026.2027](https://web.facebook.com/https.willy.jr.carnasa.gailo2026.2027)

When reporting a bug, please include your OS/architecture (`amd64` or `arm64`), relevant `docker compose ps` output, and redacted logs — **never share `.env`, API keys, `keys/secret.key`, or real target credentials**.

---

## 🙏 Credits & License

- **Original ARTEX:** [Autumn-27](https://github.com/Autumn-27)
- **Upstream Community Continuation:** [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)
- **License:** Distributed under **GNU Affero General Public License v3.0 (AGPL-3.0)**.
- **Disclaimer:** Intended strictly for owned systems or explicitly authorized security testing.
