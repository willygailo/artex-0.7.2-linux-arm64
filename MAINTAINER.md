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

This distribution of **ARTEX (`artex-0.7.2-linux-arm64`)** is actively maintained by **[@willygailo](https://github.com/willygailo)** to keep the full Docker stack — **ARTEX**, **Playwright Browser MCP**, **ScopeSentry**, custom worker tooling, and assessment skills — **stable, reproducible, documented, and safe to upgrade**.

From packaging and troubleshooting Compose deployments, tuning memory limits and volume mounts, fixing configuration edge cases, building the authorized prompt library, to curating and validating custom skills — every update focuses on keeping this setup dependable for real-world, authorized security assessment workflows.

---

## 🧩 Maintained Components

| Component | Path | What Is Maintained |
| :--- | :--- | :--- |
| **ARTEX Docker Stack** | [`artex-docker/docker-compose.ghcr.yml`](artex-docker/docker-compose.ghcr.yml), [`artex-docker/docker-compose.local.yml`](artex-docker/docker-compose.local.yml) | Multi-arch GHCR setup kept clean from local overrides (`../skills:/app/skills:ro`, healthchecks, extra `.env` pass-throughs) |
| **Playwright Browser MCP** | [`artex-docker/docker-compose.playwright.yml`](artex-docker/docker-compose.playwright.yml) | Internal-only headless Chromium HTTP sidecar (`http://playwright-mcp:8931/mcp`) with memory/shm tuning |
| **Custom Worker Overlay** | [`artex-docker/Dockerfile.worker`](artex-docker/Dockerfile.worker), [`artex-docker/docker-compose.worker-tools.yml`](artex-docker/docker-compose.worker-tools.yml) | Thin `artex-worker` extension adding DNS, TLS, and web-audit CLI tools without modifying upstream Compose files |
| **ScopeSentry Stack** | [`scopesentry-docker/docker-compose.yml`](scopesentry-docker/docker-compose.yml) | MongoDB 7, Redis 7, ScopeSentry Web/MCP (`:8082`), resource caps, and safe custom plugin staging workflow |
| **Skills Library (23 Skills)** | [`skills/`](skills/) | 14 bundled + 9 added authorized skills (`dns-audit`, `web-tls-headers`, `web-content-discovery`, `web-app-testing`, `cms-framework-audit`, `network-service-recon`, `secrets-hygiene`, `red-team-planner`, `origin-ip-reveal`) |
| **Prompt Library** | [`prompt.md`](prompt.md) | Templates `#0`–`#26` for authorized, non-destructive assessments and ScopeSentry MCP workflows |
| **Update, Backup & Doctor Script** | [`update.sh`](update.sh) | Overlay-aware upstream checks, verified Postgres + `keys/` + MongoDB backups, image bumps, and `./update.sh doctor` |
| **Validation & CI** | [`scripts/validate.sh`](scripts/validate.sh), [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Automated YAML frontmatter, link, bash syntax, git hygiene, and layered Compose validation |
| **Documentation** | [`README.md`](README.md), [`W-Instalition.md`](W-Instalition.md), [`Docker-Run.md`](Docker-Run.md) | Step-by-step installation, daily operations, troubleshooting, and release setup notes |

---

## 🛠️ Stability & Maintenance Standards

Every release and fix follows these practices:

- **Non-destructive upgrades:** Customizations stay in overlays (`docker-compose.local.yml`, `docker-compose.worker-tools.yml`, `docker-compose.playwright.yml`, `skills/`) so upstream `update.sh sync-files` stays clean.
- **Secret & data hygiene:** `.env`, `keys/`, `data/`, `backups/`, and imported plugin archives (`W-skills.zip`, `scopesentry-docker/plugins/`) stay strictly git-ignored and excluded from release archives.
- **Verified skills & configs:** All `skills/*/SKILL.md` files pass YAML frontmatter/name checks, and layered Docker Compose configs are checked with `docker compose ... config --quiet`.
- **Release integrity:** Release archives are built cleanly via `git archive` and published with a matching `SHA256SUMS` file.
- **Tag separation:** Fork/tooling releases use suffixed tags (e.g., `v0.7.2-tools.1`) so they never collide with upstream ARTEX versions (`v0.7.3+`).
- **Authorized use only:** All skills, templates, and staged plugins prioritize non-destructive, scope-gated, evidence-backed workflows.

---

## 🚀 Notable Releases

| Tag | Highlights |
| :--- | :--- |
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
