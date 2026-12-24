# syntax=docker/dockerfile:1
#
# Fast, hardened, self-contained ARTEX Unified Docker build.
# Uses python:3.12-slim-bookworm base + locally compiled ARTEX binary
# and pre-staged Linux binaries/templates/sqlmap in .docker-staging/ (via
# ./scripts/stage-tools.sh). Zero ghcr.io/baarai/* dependency.
#
# Optional & pinned tool packs are installed via shared scripts/docker-install-packs.sh
# with dual-arch (amd64 + arm64) SHA-256 verification from deploy/tool-pins.env.
#
# For clean CI/online multi-stage compilation from scratch, use:
#   source-artex/Dockerfile.from-source

FROM python:3.12-slim-bookworm
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG ARTEX_VERSION=0.3.15-unified
LABEL org.opencontainers.image.title="ARTEX Unified" \
      org.opencontainers.image.version="${ARTEX_VERSION}" \
      org.opencontainers.image.description="Self-contained non-root ARTEX (Go + Next.js) with pinned core tools (+ optional Red Team API / CI/CD / DevSecOps packs), templates, sqlmap, 42 skills, 10 hardening policy packs, 17 Swarm specialists, and wordlists"

# Core CLI + DNS/TLS/binary-inspection packages available in Debian bookworm.
# Note: arjun, wafw00f, dnsrecon are installed from pinned PyPI wheels below
# (and gobuster/govulncheck come from .docker-staging/bin/ or Dockerfile.from-source).
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget jq unzip binutils \
      dnsutils iputils-ping netcat-openbsd whois nmap openssl; \
    for pkg in sslscan whatweb; do \
      if apt-cache show "$pkg" >/dev/null 2>&1; then \
        apt-get install -y --no-install-recommends "$pkg" || echo "WARN: skipped $pkg"; \
      else \
        echo "SKIP (not in base apt repos): $pkg"; \
      fi; \
    done; \
    rm -rf /var/lib/apt/lists/*

# Copy staged Linux Go recon binaries, nuclei-templates, and sqlmap.
COPY .docker-staging/bin/ /usr/local/bin/
COPY .docker-staging/opt/ /opt/

RUN set -eux; \
    chmod 0755 /usr/local/bin/*; \
    if [ -d /opt/nuclei-templates ]; then chmod -R a+rX /opt/nuclei-templates; fi; \
    if [ -d /opt/sqlmap ]; then \
      chmod -R a+rX /opt/sqlmap; \
      printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap; \
      chmod 0755 /usr/local/bin/sqlmap; \
    fi

# Shared fail-closed tool-pack configuration (defaults live in deploy/tool-pins.env).
ARG REQUIRE_TOOL_SHA256=1
ARG INSTALL_WEB_RECON_TOOLS=1
ARG INSTALL_ORIGIN_IP_TOOLS=0
ARG INCLUDE_BBOT=0
ARG INSTALL_SKILL_TOOLS=0
ARG INSTALL_DEVSECOPS_TOOLS=0
ARG INSTALL_CLOUD_IAC_TOOLS=0
ARG INSTALL_CVE_TOOLS=0
ARG INSTALL_REDTEAM_API_PACK=0
ARG INSTALL_CICD_IAC_PACK=0

# Optional per-tool SHA-256 overrides (empty = use verified dual-arch pin in deploy/tool-pins.env).
ARG GITLEAKS_SHA256=""
ARG TRUFFLEHOG_SHA256=""
ARG FEROXBUSTER_SHA256=""
ARG TESTSSL_SHA256=""
ARG TRIVY_SHA256=""
ARG SYFT_SHA256=""
ARG OSV_SCANNER_SHA256=""
ARG GRPCURL_SHA256=""
ARG WEBSOCAT_SHA256=""
ARG GRYPE_SHA256=""
ARG KITERUNNER_SHA256=""
ARG ACTIONLINT_SHA256=""
ARG ZIZMOR_SHA256=""
ARG HADOLINT_SHA256=""
ARG CONFTEST_SHA256=""
ARG COSIGN_SHA256=""
ARG YQ_SHA256=""

# Install selected packs using bind-mounted installer + pins (nothing left in image).
RUN --mount=type=bind,source=scripts/docker-install-packs.sh,target=/tmp/docker-install-packs.sh,ro \
    --mount=type=bind,source=deploy/tool-pins.env,target=/tmp/tool-pins.env,ro \
    set -eux; \
    packs=""; \
    [ "${INSTALL_WEB_RECON_TOOLS}" = "1" ]  && packs="${packs} web-recon"; \
    [ "${INSTALL_ORIGIN_IP_TOOLS}" = "1" ]  && packs="${packs} origin-ip"; \
    [ "${INCLUDE_BBOT}" = "1" ]             && packs="${packs} bbot"; \
    [ "${INSTALL_SKILL_TOOLS}" = "1" ]      && packs="${packs} skill"; \
    [ "${INSTALL_DEVSECOPS_TOOLS}" = "1" ]  && packs="${packs} devsecops"; \
    [ "${INSTALL_CLOUD_IAC_TOOLS}" = "1" ]  && packs="${packs} cloud-iac"; \
    [ "${INSTALL_CVE_TOOLS}" = "1" ]        && packs="${packs} cve"; \
    [ "${INSTALL_REDTEAM_API_PACK}" = "1" ] && packs="${packs} redteam-api"; \
    [ "${INSTALL_CICD_IAC_PACK}" = "1" ]    && packs="${packs} cicd-iac"; \
    if [ -n "${packs}" ]; then \
      REQUIRE_TOOL_SHA256="${REQUIRE_TOOL_SHA256}" \
      GITLEAKS_SHA256="${GITLEAKS_SHA256}" \
      TRUFFLEHOG_SHA256="${TRUFFLEHOG_SHA256}" \
      FEROXBUSTER_SHA256="${FEROXBUSTER_SHA256}" \
      TESTSSL_SHA256="${TESTSSL_SHA256}" \
      TRIVY_SHA256="${TRIVY_SHA256}" \
      SYFT_SHA256="${SYFT_SHA256}" \
      OSV_SCANNER_SHA256="${OSV_SCANNER_SHA256}" \
      GRPCURL_SHA256="${GRPCURL_SHA256}" \
      WEBSOCAT_SHA256="${WEBSOCAT_SHA256}" \
      GRYPE_SHA256="${GRYPE_SHA256}" \
      KITERUNNER_SHA256="${KITERUNNER_SHA256}" \
      ACTIONLINT_SHA256="${ACTIONLINT_SHA256}" \
      ZIZMOR_SHA256="${ZIZMOR_SHA256}" \
      HADOLINT_SHA256="${HADOLINT_SHA256}" \
      CONFTEST_SHA256="${CONFTEST_SHA256}" \
      COSIGN_SHA256="${COSIGN_SHA256}" \
      YQ_SHA256="${YQ_SHA256}" \
      bash /tmp/docker-install-packs.sh --pins /tmp/tool-pins.env ${packs}; \
    fi

# Smoke-check helper verifying core, parity, and optional packs grouped by tier.
RUN cat <<'EOF' > /usr/local/bin/artex-toolcheck
#!/bin/sh
set -u
check_group() {
  label="$1"; shift
  echo "--- ${label} ---"
  for c in "$@"; do
    if command -v "$c" >/dev/null 2>&1; then
      printf "  [OK]      %-18s %s\n" "$c" "$(command -v "$c")"
    else
      printf "  [MISSING] %-18s\n" "$c"
    fi
  done
}
echo "=== ARTEX Unified Tool Check ==="
echo "arch: $(uname -m) | uid: $(id -u)"
check_group "Tier A: Core & Go Parity" \
  curl openssl jq whois dig host nmap strings rg python3 \
  httpx nuclei ffuf katana subfinder dnsx tlsx naabu cdncheck mapcidr asnmap \
  alterx urlfinder interactsh-client gau waybackurls assetfinder gospider \
  hakrawler jsluice qsreplace unfurl anew subzy favirecon mantra \
  gobuster govulncheck arjun wafw00f dnsrecon sqlmap dalfox sslscan whatweb
check_group "Tier B: Red Team API/TLS/Auth Pack (optional)" \
  kr jwt_tool sslyze schemathesis dirsearch
check_group "Tier C: CI/CD & IaC Audit Pack (optional)" \
  actionlint zizmor hadolint conftest cosign yq
check_group "Tier D: Existing Optional Packs" \
  bbot gitleaks trufflehog feroxbuster testssl.sh trivy syft semgrep \
  checkov osv-scanner grpcurl websocat grype pip-audit \
  zano-cfleak cloudrip cloakquest3r origin-ip-bypass
echo "--- Templates / Wordlists / Skills / Policies ---"
if [ -d /opt/nuclei-templates ]; then echo "  [OK] /opt/nuclei-templates"; else echo "  [MISSING] /opt/nuclei-templates"; fi
if [ -d /opt/wordlists ]; then echo "  [OK] /opt/wordlists ($(ls -1 /opt/wordlists | wc -l) entries)"; else echo "  [MISSING] /opt/wordlists"; fi
if [ -d /app/skills ]; then echo "  [OK] /app/skills ($(find /app/skills -mindepth 2 -maxdepth 2 -name SKILL.md | wc -l) skills)"; else echo "  [MISSING] /app/skills"; fi
if [ -d /app/policies/hardening ]; then echo "  [OK] /app/policies/hardening ($(find /app/policies/hardening -maxdepth 1 -name '*.yaml' | wc -l) packs)"; else echo "  [MISSING] /app/policies/hardening"; fi
EOF
RUN chmod 0755 /usr/local/bin/artex-toolcheck

# Create unprivileged runtime user (UID/GID 10001) matching ARTEX security posture.
RUN set -eux; \
    groupadd --gid 10001 artex; \
    useradd --uid 10001 --gid 10001 --home-dir /home/artex --create-home --shell /bin/sh artex; \
    mkdir -p /app/data /app/keys; \
    chown -R 10001:10001 /app /home/artex

WORKDIR /app
COPY --chown=10001:10001 .docker-staging/artex /app/artex
COPY --chown=10001:10001 source-artex/start.sh /app/start.sh
COPY --chown=10001:10001 skills/ /app/skills/
COPY --chown=10001:10001 policies/ /app/policies/
COPY --chown=10001:10001 wordlists/ /opt/wordlists/
RUN chmod +x /app/artex /app/start.sh && chmod -R a+rX /app/skills /app/policies /opt/wordlists

ENV HOME=/home/artex \
    ARTEX_JWT_KEY_DIR=/app/keys \
    ARTEX_POLICIES_DIR=/app/policies/hardening \
    ARTEX_DISABLE_SELFUPDATE=1 \
    WORDLISTS_DIR=/opt/wordlists \
    FFUF_WORDLISTS_DIR=/opt/wordlists

USER 10001:10001
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD ["curl", "-fsS", "--max-time", "3", "http://127.0.0.1:8787/readyz"]
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
