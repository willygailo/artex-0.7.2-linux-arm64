# syntax=docker/dockerfile:1
#
# Fast, hardened, self-contained ARTEX Unified Docker build.
# Uses cached python:3.12-slim-bookworm base + locally compiled ARTEX binary
# and pre-staged Linux binaries/templates/sqlmap in .docker-staging/ (via
# ./scripts/stage-tools.sh). Zero ghcr.io/baarai/* dependency.
#
# For clean CI/online multi-stage compilation from scratch, use:
#   source-artex/Dockerfile.from-source

FROM python:3.12-slim-bookworm
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ARG ARTEX_VERSION=0.3.15-unified
LABEL org.opencontainers.image.title="ARTEX Unified" \
      org.opencontainers.image.version="${ARTEX_VERSION}" \
      org.opencontainers.image.description="Self-contained non-root ARTEX (Go + Next.js) with 43+ core tools (+ optional packs), templates, sqlmap, 42 skills, 10 hardening policy packs, 17 Swarm specialists, and wordlists"

# Core CLI + DNS/TLS/web-audit packages from Debian bookworm (matches cached layer!).
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget jq unzip \
      dnsutils iputils-ping netcat-openbsd whois nmap openssl; \
    for pkg in sslscan dnsrecon wafw00f whatweb gobuster arjun; do \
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

# Optional audited origin-IP exposure tools (set INSTALL_ORIGIN_IP_TOOLS=1 when network allows).
ARG INSTALL_ORIGIN_IP_TOOLS=0
ARG OIB_COMMIT=dbe728cb5062bc391f6f8fdc883f50d938836fbc
ARG ZANO_COMMIT=31d2b59a95d0c6522da85ed431f15d8c6b8efa73
ARG CLOUDRIP_COMMIT=5bd7d54a6976e86bcb5a816886b2b8432a81967c
ARG CLOAK_COMMIT=2c6faf649170b194e12915c657d9c7ad8c7b6add

RUN set -eux; \
    if [ "${INSTALL_ORIGIN_IP_TOOLS}" = "1" ]; then \
      export DEBIAN_FRONTEND=noninteractive; \
      apt-get update; \
      apt-get install -y --no-install-recommends git; \
      python3 -m venv /opt/origin-venv; \
      /opt/origin-venv/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 \
        requests dnspython colorama pyfiglet tqdm ipwhois prettytable beautifulsoup4 cryptography; \
      mkdir -p /opt/origin-tools; \
      clone_pinned() { \
        name="$1"; url="$2"; sha="$3"; \
        git init "/opt/origin-tools/${name}"; \
        git -C "/opt/origin-tools/${name}" remote add origin "$url"; \
        git -C "/opt/origin-tools/${name}" fetch --depth 1 origin "$sha"; \
        git -C "/opt/origin-tools/${name}" checkout --detach FETCH_HEAD; \
        rm -rf "/opt/origin-tools/${name}/.git"; \
      }; \
      clone_pinned origin-ip-bypass https://github.com/MalikHamza7/Origin-Ip-Bypass.git "${OIB_COMMIT}"; \
      clone_pinned zano-cfleak      https://github.com/zanosecurity/Zano-CFLeak.git     "${ZANO_COMMIT}"; \
      clone_pinned cloudrip         https://github.com/moscovium-mc/CloudRip.git        "${CLOUDRIP_COMMIT}"; \
      clone_pinned cloakquest3r     https://github.com/spyboy-productions/CloakQuest3r.git "${CLOAK_COMMIT}"; \
      chmod -R a+rX /opt/origin-venv /opt/origin-tools; \
      printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/zano-cfleak/zanocfleak.py "$@"\n' > /usr/local/bin/zano-cfleak; \
      printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/cloudrip/cloudrip.py "$@"\n' > /usr/local/bin/cloudrip; \
      printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/cloakquest3r/cloakquest3r.py "$@"\n' > /usr/local/bin/cloakquest3r; \
      printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/origin-ip-bypass/main.py "$@"\n' > /usr/local/bin/origin-ip-bypass; \
      chmod 0755 /usr/local/bin/zano-cfleak /usr/local/bin/cloudrip /usr/local/bin/cloakquest3r /usr/local/bin/origin-ip-bypass; \
      apt-get purge -y --auto-remove git || true; \
      rm -rf /var/lib/apt/lists/*; \
    fi

# Optional bbot install (off by default to keep build fast and lean).
ARG INCLUDE_BBOT=0
RUN set -eux; \
    if [ "${INCLUDE_BBOT}" = "1" ]; then \
      python3 -m venv /opt/bbot; \
      /opt/bbot/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 bbot; \
      ln -sf /opt/bbot/bin/bbot /usr/local/bin/bbot; \
      chmod -R a+rX /opt/bbot; \
    fi

# Missing tools already referenced by shipped skills (testssl.sh, gitleaks, trufflehog, feroxbuster).
# Set INSTALL_SKILL_TOOLS=1 when network allows (checksum-verified / pinned releases).
# Set REQUIRE_TOOL_SHA256=1 to fail closed when any optional tool SHA256 arg is empty.
ARG REQUIRE_TOOL_SHA256=0
ARG INSTALL_SKILL_TOOLS=0
ARG GITLEAKS_VERSION=8.24.2
ARG GITLEAKS_SHA256=""
ARG TRUFFLEHOG_VERSION=3.88.14
ARG TRUFFLEHOG_SHA256=""
ARG FEROXBUSTER_VERSION=2.11.0
ARG FEROXBUSTER_SHA256=""
ARG TESTSSL_VERSION=3.2.5
ARG TESTSSL_SHA256=""
RUN set -eux; \
    if [ "${INSTALL_SKILL_TOOLS}" = "1" ]; then \
      export DEBIAN_FRONTEND=noninteractive; \
      apt-get update && apt-get install -y --no-install-recommends bsdmainutils procps; \
      verify_sha() { f="$1"; expected="$2"; if [ -n "$expected" ]; then echo "${expected}  ${f}" | sha256sum -c -; elif [ "${REQUIRE_TOOL_SHA256}" = "1" ]; then echo "ERROR: missing required SHA256 for ${f}" >&2; exit 1; fi; }; \
      arch="$(uname -m)"; \
      case "$arch" in \
        x86_64)  gl_arch="x64"; th_arch="amd64"; fb_arch="x86_64" ;; \
        aarch64) gl_arch="arm64"; th_arch="arm64"; fb_arch="aarch64" ;; \
        *) echo "Unsupported arch: $arch" >&2; exit 1 ;; \
      esac; \
      curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz" -o /tmp/gitleaks.tgz; \
      verify_sha /tmp/gitleaks.tgz "${GITLEAKS_SHA256}"; \
      tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks && chmod 0755 /usr/local/bin/gitleaks && rm -f /tmp/gitleaks.tgz; \
      curl -fsSL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${th_arch}.tar.gz" -o /tmp/trufflehog.tgz; \
      verify_sha /tmp/trufflehog.tgz "${TRUFFLEHOG_SHA256}"; \
      tar -xzf /tmp/trufflehog.tgz -C /usr/local/bin trufflehog && chmod 0755 /usr/local/bin/trufflehog && rm -f /tmp/trufflehog.tgz; \
      curl -fsSL "https://github.com/epi052/feroxbuster/releases/download/v${FEROXBUSTER_VERSION}/${fb_arch}-linux-feroxbuster.zip" -o /tmp/ferox.zip; \
      verify_sha /tmp/ferox.zip "${FEROXBUSTER_SHA256}"; \
      unzip -o /tmp/ferox.zip -d /usr/local/bin feroxbuster && chmod 0755 /usr/local/bin/feroxbuster && rm -f /tmp/ferox.zip; \
      curl -fsSL "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz" -o /tmp/testssl.tgz; \
      verify_sha /tmp/testssl.tgz "${TESTSSL_SHA256}"; \
      rm -rf /opt/testssl.sh && mkdir -p /opt/testssl.sh; \
      tar -xzf /tmp/testssl.tgz --strip-components=1 -C /opt/testssl.sh && rm -f /tmp/testssl.tgz; \
      chmod -R a+rX /opt/testssl.sh && chmod 0755 /opt/testssl.sh/testssl.sh; \
      ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh; \
      ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl; \
      rm -rf /var/lib/apt/lists/*; \
    fi

# Optional heavy DevSecOps tools (trivy, syft, semgrep) for supply-chain-sbom skill.
ARG INSTALL_DEVSECOPS_TOOLS=0
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=""
ARG SYFT_VERSION=1.20.0
ARG SYFT_SHA256=""
RUN set -eux; \
    if [ "${INSTALL_DEVSECOPS_TOOLS}" = "1" ]; then \
      verify_sha() { f="$1"; expected="$2"; if [ -n "$expected" ]; then echo "${expected}  ${f}" | sha256sum -c -; elif [ "${REQUIRE_TOOL_SHA256}" = "1" ]; then echo "ERROR: missing required SHA256 for ${f}" >&2; exit 1; fi; }; \
      arch="$(uname -m)"; \
      case "$arch" in \
        x86_64)  tv_arch="64bit"; sy_arch="amd64" ;; \
        aarch64) tv_arch="ARM64"; sy_arch="arm64" ;; \
        *) echo "Unsupported arch: $arch" >&2; exit 1 ;; \
      esac; \
      curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${tv_arch}.tar.gz" -o /tmp/trivy.tgz; \
      verify_sha /tmp/trivy.tgz "${TRIVY_SHA256}"; \
      tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy && chmod 0755 /usr/local/bin/trivy && rm -f /tmp/trivy.tgz; \
      curl -fsSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${sy_arch}.tar.gz" -o /tmp/syft.tgz; \
      verify_sha /tmp/syft.tgz "${SYFT_SHA256}"; \
      tar -xzf /tmp/syft.tgz -C /usr/local/bin syft && chmod 0755 /usr/local/bin/syft && rm -f /tmp/syft.tgz; \
      python3 -m venv /opt/semgrep; \
      /opt/semgrep/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 semgrep; \
      ln -sf /opt/semgrep/bin/semgrep /usr/local/bin/semgrep; \
      chmod -R a+rX /opt/semgrep; \
    fi

# Optional Cloud/IaC/API tools (checkov, osv-scanner, grpcurl, websocat).
# Set INSTALL_CLOUD_IAC_TOOLS=1 when building online; clean fallback when absent.
ARG INSTALL_CLOUD_IAC_TOOLS=0
ARG OSV_SCANNER_VERSION=1.9.2
ARG OSV_SCANNER_SHA256=""
ARG GRPCURL_VERSION=1.9.2
ARG GRPCURL_SHA256=""
ARG WEBSOCAT_VERSION=1.14.0
ARG WEBSOCAT_SHA256=""
RUN set -eux; \
    if [ "${INSTALL_CLOUD_IAC_TOOLS}" = "1" ]; then \
      verify_sha() { f="$1"; expected="$2"; if [ -n "$expected" ]; then echo "${expected}  ${f}" | sha256sum -c -; elif [ "${REQUIRE_TOOL_SHA256}" = "1" ]; then echo "ERROR: missing required SHA256 for ${f}" >&2; exit 1; fi; }; \
      arch="$(uname -m)"; \
      case "$arch" in \
        x86_64)  osv_arch="amd64"; grpc_arch="x86_64"; ws_file="websocat.x86_64-unknown-linux-musl" ;; \
        aarch64) osv_arch="arm64"; grpc_arch="arm64";  ws_file="websocat_max.aarch64-unknown-linux-musl" ;; \
        *) echo "Unsupported arch: $arch" >&2; exit 1 ;; \
      esac; \
      curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${osv_arch}" -o /tmp/osv-scanner; \
      verify_sha /tmp/osv-scanner "${OSV_SCANNER_SHA256}"; \
      install -m 0755 /tmp/osv-scanner /usr/local/bin/osv-scanner && rm -f /tmp/osv-scanner; \
      curl -fsSL "https://github.com/fullstorydev/grpcurl/releases/download/v${GRPCURL_VERSION}/grpcurl_${GRPCURL_VERSION}_linux_${grpc_arch}.tar.gz" -o /tmp/grpcurl.tgz; \
      verify_sha /tmp/grpcurl.tgz "${GRPCURL_SHA256}"; \
      tar -xzf /tmp/grpcurl.tgz -C /usr/local/bin grpcurl && chmod 0755 /usr/local/bin/grpcurl && rm -f /tmp/grpcurl.tgz; \
      curl -fsSL "https://github.com/vi/websocat/releases/download/v${WEBSOCAT_VERSION}/${ws_file}" -o /tmp/websocat; \
      verify_sha /tmp/websocat "${WEBSOCAT_SHA256}"; \
      install -m 0755 /tmp/websocat /usr/local/bin/websocat && rm -f /tmp/websocat; \
      python3 -m venv /opt/checkov; \
      /opt/checkov/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 checkov; \
      ln -sf /opt/checkov/bin/checkov /usr/local/bin/checkov; \
      chmod -R a+rX /opt/checkov; \
    fi

# Optional CVE / SBOM / ecosystem audit pack (grype, pip-audit).
ARG INSTALL_CVE_TOOLS=0
ARG GRYPE_VERSION=0.90.0
ARG GRYPE_SHA256=""
RUN set -eux; \
    if [ "${INSTALL_CVE_TOOLS}" = "1" ]; then \
      verify_sha() { f="$1"; expected="$2"; if [ -n "$expected" ]; then echo "${expected}  ${f}" | sha256sum -c -; elif [ "${REQUIRE_TOOL_SHA256}" = "1" ]; then echo "ERROR: missing required SHA256 for ${f}" >&2; exit 1; fi; }; \
      arch="$(uname -m)"; \
      case "$arch" in \
        x86_64)  gr_arch="amd64" ;; \
        aarch64) gr_arch="arm64" ;; \
        *) echo "Unsupported arch: $arch" >&2; exit 1 ;; \
      esac; \
      curl -fsSL "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_${gr_arch}.tar.gz" -o /tmp/grype.tgz; \
      verify_sha /tmp/grype.tgz "${GRYPE_SHA256}"; \
      tar -xzf /tmp/grype.tgz -C /usr/local/bin grype && chmod 0755 /usr/local/bin/grype && rm -f /tmp/grype.tgz; \
      python3 -m venv /opt/pip-audit; \
      /opt/pip-audit/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 pip-audit; \
      ln -sf /opt/pip-audit/bin/pip-audit /usr/local/bin/pip-audit; \
      chmod -R a+rX /opt/pip-audit; \
    fi

# Smoke-check helper verifying binaries, templates, wordlists, and skills.
RUN cat <<'EOF' > /usr/local/bin/artex-toolcheck
#!/bin/sh
set -u
echo "=== ARTEX Unified Tool Check ==="
echo "arch: $(uname -m) | uid: $(id -u)"
for c in curl openssl jq whois dig host nmap httpx nuclei ffuf katana subfinder dnsx \
         tlsx naabu cdncheck mapcidr asnmap alterx urlfinder interactsh-client \
         gau waybackurls assetfinder gospider hakrawler jsluice qsreplace unfurl anew \
         subzy favirecon mantra sslscan dnsrecon wafw00f whatweb gobuster arjun \
         sqlmap dalfox rg python3 bbot gitleaks trufflehog feroxbuster testssl.sh trivy syft semgrep \
         checkov osv-scanner grpcurl websocat grype pip-audit govulncheck \
         zano-cfleak cloudrip cloakquest3r origin-ip-bypass; do
  if command -v "$c" >/dev/null 2>&1; then
    printf "  [OK]      %-18s %s\n" "$c" "$(command -v "$c")"
  else
    printf "  [MISSING] %-18s\n" "$c"
  fi
done
echo "=== Templates / Wordlists / Skills ==="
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
