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

This distribution of **ARTEX** is actively maintained by **[@willygailo](https://github.com/willygailo)** as a **unified, self-contained Docker build (`0.3.15-unified`)** built directly from [`source-artex/`](source-artex/) — bundling the Go backend, embedded Next.js UI, non-root `UID 10001` runtime, persistent `jwt.key` storage, Go hardening guards, LLM timeouts, 27+ recon binaries, `nuclei-templates`, `sqlmap`, `wordlists/`, **23 assessment skills**, and optional **Playwright Browser MCP** and **ScopeSentry** Compose profiles. Legacy prebuilt `v0.7.2` GHCR configs remain preserved under [`artex-docker/`](artex-docker/) and [`scopesentry-docker/`](scopesentry-docker/).

From packaging and troubleshooting Compose deployments, tuning memory limits and volume mounts, fixing configuration edge cases, building the authorized prompt library, to curating and validating custom skills — every update focuses on keeping this setup dependable for real-world, authorized security assessment workflows.

---

## 🧩 Maintained Components

| Component | Path | What Is Maintained |
| :--- | :--- | :--- |
| **Unified Root Stack (`0.3.15-unified`)** | [`docker-compose.yml`](docker-compose.yml), [`.env.example`](.env.example), [`source-artex/Dockerfile`](source-artex/Dockerfile), [`source-artex/Dockerfile.from-source`](source-artex/Dockerfile.from-source) | Single self-contained non-root (`UID 10001`) build from `source-artex/` with persistent `./data/keys/jwt.key`, zero `ghcr.io/baarai/*` dependency, and optional `browser`, `scopesentry`, and `scan` profiles |
| **Go Hardening & Env Controls** | [`source-artex/agent/hardening.go`](source-artex/agent/hardening.go), [`source-artex/agent/provider.go`](source-artex/agent/provider.go), [`source-artex/config/config.go`](source-artex/config/config.go), [`source-artex/server/server.go`](source-artex/server/server.go) | Nonce-based prompt-injection boundary, fail-loop & scoped anti-poll guards, noise profile/UA directives, turn-budget fallbacks, LLM stall timeouts, URL-safe `ARTEX_PG_*` DSN assembly, and `ARTEX_JWT_KEY_DIR` |
| **Offline Staging Helper** | [`scripts/stage-tools.sh`](scripts/stage-tools.sh) | Reproducibly compiles `source-artex/` and stages local Linux recon binaries, `nuclei-templates`, and `sqlmap` into gitignored `.docker-staging/` |
| **Standalone Playwright MCP** | [`Dockerfile.playwright-mcp`](Dockerfile.playwright-mcp) | Internal-only headless Chromium HTTP sidecar (`http://playwright-mcp:8931/mcp`, `--profile browser`) with zero `ghcr.io/baarai/artex` dependency |
| **Legacy GHCR Stack (Preserved)** | [`artex-docker/`](artex-docker/), [`scopesentry-docker/`](scopesentry-docker/) | Legacy prebuilt `v0.7.2` GHCR overlays and companion ScopeSentry configs kept intact as reference |
| **Skills Library (23 Skills)** | [`skills/`](skills/) | 14 bundled + 9 added authorized skills (`dns-audit`, `web-tls-headers`, `web-content-discovery`, `web-app-testing`, `cms-framework-audit`, `network-service-recon`, `secrets-hygiene`, `red-team-planner`, `origin-ip-reveal`) |
| **One-Shot Autonomous Prompt** | [`Prompt.md`](Prompt.md) | Single copy-paste Wave 0–6 autonomous Swarm prompt for authorized targets (`{'URL/IP/DOMAIN'}`) |
| **Local Ops Helper (`ops.sh`)** | [`scripts/ops.sh`](scripts/ops.sh) | Local-only `backup` (`artex-postgres`, `./data/keys/`, ScopeSentry MongoDB) and `doctor` health checks — zero external GitHub/GHCR calls (replaces removed root `update.sh` & `start.sh`) |
| **Validation & CI** | [`scripts/validate.sh`](scripts/validate.sh), [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Automated YAML frontmatter, link, shell syntax (`stage-tools.sh` included), git hygiene, unified + legacy Compose validation, and Go unit tests |
| **Documentation** | [`README.md`](README.md), [`W-Instalition.md`](W-Instalition.md), [`Docker-Run.md`](Docker-Run.md) | Unified single-build setup, daily operations, hardening controls, and legacy reference notes |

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
| **`0.3.15-unified` (local `main`)** | Unified self-contained Docker build from `source-artex/`, non-root `UID 10001`, persistent `./data/keys/jwt.key`, `scripts/stage-tools.sh`, `scripts/ops.sh` (replacing root `update.sh` & `start.sh`), `Dockerfile.from-source`, standalone `Dockerfile.playwright-mcp`, live-verified 6-container stack (`artex`, `artex-postgres`, `artex-playwright-mcp`, `scope-sentry` `v1.9.4`, `scopesentry-mongodb`, `scopesentry-redis`), both HTTP MCP handshakes verified, Go hardening/pacing/budget/timeout controls, 43 verified CLI tools, 23 skills, and CI `go test` |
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
