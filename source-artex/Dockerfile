# syntax=docker/dockerfile:1
#
# ARTEX source-dev runtime image (multi-stage, tool-parity with artex-worker-kali:0.7.2).
# Copies static Go recon binaries, nuclei templates, sqlmap, wordlists, and audited
# origin-IP tool sources directly from local artex-worker-kali:0.7.2 (zero extra Go
# downloads) and builds an isolated Python 3.12 /opt/origin-venv cleanly for this image.
#
# Build (from source-artex/):
#   ARTEX_OUTPUT=dist/amd64/artex ./build.sh --target linux/amd64
#   docker compose -f docker-compose.dev.yml up -d --build
FROM artex-worker-kali:0.7.2 AS worker_tools

FROM python:3.12-slim-bookworm
ARG TARGETARCH

# Core CLI + DNS/TLS/web-audit packages from Debian bookworm.
# Node 20.x via NodeSource for Playwright MCP/CLI compatibility.
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap openssl; \
    for pkg in sslscan dnsrecon wafw00f whatweb gobuster arjun; do \
      if apt-cache show "$pkg" >/dev/null 2>&1; then \
        apt-get install -y --no-install-recommends "$pkg" || echo "WARN: skipped $pkg"; \
      fi; \
    done; \
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash -; \
    apt-get install -y --no-install-recommends nodejs; \
    rm -rf /var/lib/apt/lists/*

# Optional local Playwright MCP/CLI + Chromium (default 0: reuse the existing
# playwright-mcp HTTP sidecar on artex-docker_default at http://playwright-mcp:8931/mcp).
ARG INSTALL_PLAYWRIGHT=0
RUN if [ "${INSTALL_PLAYWRIGHT}" = "1" ]; then \
      npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
      && playwright-cli --help \
      && playwright install --with-deps chromium \
      && rm -rf /var/lib/apt/lists/*; \
    else \
      echo "SKIP local Chromium/Playwright (use http://playwright-mcp:8931/mcp sidecar)"; \
    fi

# Copy static Go recon binaries, nuclei templates, sqlmap, wordlists, and audited
# origin-IP repo sources from local artex-worker-kali:0.7.2.
COPY --from=worker_tools /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=worker_tools /usr/local/bin/httpx /usr/local/bin/httpx
COPY --from=worker_tools /usr/local/bin/katana /usr/local/bin/katana
COPY --from=worker_tools /usr/local/bin/subfinder /usr/local/bin/subfinder
COPY --from=worker_tools /usr/local/bin/ffuf /usr/local/bin/ffuf
COPY --from=worker_tools /usr/local/bin/dalfox /usr/local/bin/dalfox
COPY --from=worker_tools /opt/nuclei-templates /opt/nuclei-templates
COPY --from=worker_tools /opt/sqlmap /opt/sqlmap
COPY --from=worker_tools /opt/wordlists /opt/wordlists
COPY --from=worker_tools /opt/origin-tools /opt/origin-tools
COPY --from=worker_tools /usr/local/bin/artex-toolcheck /usr/local/bin/artex-toolcheck

# Build isolated Python 3.12 venv for origin-IP tools (avoids 3.11 -> 3.12 ABI mismatch).
RUN set -eux; \
    python3 -m venv /opt/origin-venv; \
    /opt/origin-venv/bin/pip install --no-cache-dir \
      requests dnspython colorama pyfiglet tqdm ipwhois prettytable beautifulsoup4 cryptography; \
    printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap; \
    printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/zano-cfleak/zanocfleak.py "$@"\n' > /usr/local/bin/zano-cfleak; \
    printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/cloudrip/cloudrip.py "$@"\n' > /usr/local/bin/cloudrip; \
    printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/cloakquest3r/cloakquest3r.py "$@"\n' > /usr/local/bin/cloakquest3r; \
    printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/origin-ip-bypass/main.py "$@"\n' > /usr/local/bin/origin-ip-bypass; \
    chmod 0755 /usr/local/bin/nuclei /usr/local/bin/httpx /usr/local/bin/katana \
      /usr/local/bin/subfinder /usr/local/bin/ffuf /usr/local/bin/dalfox \
      /usr/local/bin/sqlmap /usr/local/bin/zano-cfleak /usr/local/bin/cloudrip \
      /usr/local/bin/cloakquest3r /usr/local/bin/origin-ip-bypass /usr/local/bin/artex-toolcheck; \
    chmod -R a+rX /opt/nuclei-templates /opt/sqlmap /opt/wordlists /opt/origin-tools /opt/origin-venv

WORKDIR /app
COPY dist/${TARGETARCH}/artex /app/artex
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh
COPY skills/ /app/skills/

VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
