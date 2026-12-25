#!/usr/bin/env bash
# Shared, fail-closed tool-pack installer for source-artex/Dockerfile and
# source-artex/Dockerfile.from-source. Reads version & dual-arch SHA-256 pins
# from deploy/tool-pins.env (env overrides take precedence for custom pinning).
#
# Usage:
#   docker-install-packs.sh --pins /tmp/tool-pins.env <pack> [<pack>...]
# Packs:
#   web-recon | origin-ip | bbot | skill | devsecops | cloud-iac | cve | redteam-api | cicd-iac
set -euo pipefail

PINS_FILE="/tmp/tool-pins.env"
PACKS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pins) PINS_FILE="$2"; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) PACKS+=("$1"); shift ;;
  esac
done

if [[ ! -f "$PINS_FILE" ]]; then
  echo "ERROR: pins file not found: $PINS_FILE" >&2
  exit 1
fi

# Load defaults from pins file without clobbering explicit non-empty env overrides.
while IFS= read -r raw_line || [[ -n "$raw_line" ]]; do
  line="${raw_line%%#*}"
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [[ -z "$line" || "$line" != *=* ]] && continue
  key="${line%%=*}"
  val="${line#*=}"
  if [[ -z "${!key:-}" ]]; then
    export "${key}=${val}"
  fi
done < "$PINS_FILE"

REQUIRE_TOOL_SHA256="${REQUIRE_TOOL_SHA256:-1}"
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "ERROR: unsupported arch: $ARCH_RAW" >&2; exit 1 ;;
esac

pick_sha() {
  local override="$1" amd64_val="$2" arm64_val="$3"
  if [[ -n "$override" ]]; then
    printf '%s' "$override"
  elif [[ "$ARCH" == "amd64" ]]; then
    printf '%s' "$amd64_val"
  else
    printf '%s' "$arm64_val"
  fi
}

verify_sha() {
  local file="$1" expected="$2"
  if [[ -n "$expected" ]]; then
    echo "${expected}  ${file}" | sha256sum -c -
  elif [[ "$REQUIRE_TOOL_SHA256" == "1" ]]; then
    echo "ERROR: missing required SHA256 for ${file}" >&2
    exit 1
  else
    echo "WARN: skipping SHA256 check for ${file} (REQUIRE_TOOL_SHA256=${REQUIRE_TOOL_SHA256})" >&2
  fi
}

fetch_file() {
  local url="$1" out="$2" expected="$3"
  local attempt max_attempts=5
  for (( attempt=1; attempt<=max_attempts; attempt++ )); do
    if curl -fsSL --http1.1 -C - --connect-timeout 30 --speed-time 60 --speed-limit 1024 \
         --retry 3 --retry-delay 3 "$url" -o "$out"; then
      if verify_sha "$out" "$expected"; then
        return 0
      fi
      rm -f "$out"
      return 1
    fi
    echo "WARN: fetch attempt ${attempt}/${max_attempts} failed for ${url}; retrying..." >&2
    sleep $((attempt * 3))
  done
  echo "ERROR: failed to download ${url} after ${max_attempts} attempts" >&2
  return 1
}

extract_bin() {
  local archive="$1" bin_name="$2" tmpdir found
  tmpdir="$(mktemp -d)"
  tar -xzf "$archive" -C "$tmpdir"
  found="$(find "$tmpdir" -type f -name "$bin_name" | head -n 1)"
  if [[ -z "$found" ]]; then
    echo "ERROR: binary '${bin_name}' not found inside ${archive}" >&2
    rm -rf "$tmpdir"
    exit 1
  fi
  install -m 0755 "$found" "/usr/local/bin/${bin_name}"
  rm -rf "$tmpdir" "$archive"
}

clone_pinned() {
  local dest="$1" url="$2" ref="$3"
  mkdir -p "$dest"
  git init "$dest" >/dev/null
  git -C "$dest" remote add origin "$url"
  git -C "$dest" fetch --depth 1 origin "$ref"
  git -C "$dest" checkout --detach FETCH_HEAD
  rm -rf "${dest}/.git"
}

install_web_recon() {
  echo "[pack:web-recon] Installing pinned arjun, wafw00f, dnsrecon into /opt/web-recon-venv..."
  python3 -m venv /opt/web-recon-venv
  /opt/web-recon-venv/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 \
    "arjun==${ARJUN_VERSION}" \
    "wafw00f==${WAFW00F_VERSION}" \
    "dnsrecon==${DNSRECON_VERSION}"
  ln -sf /opt/web-recon-venv/bin/arjun /usr/local/bin/arjun
  ln -sf /opt/web-recon-venv/bin/wafw00f /usr/local/bin/wafw00f
  ln -sf /opt/web-recon-venv/bin/dnsrecon /usr/local/bin/dnsrecon
  chmod -R a+rX /opt/web-recon-venv
}

install_origin_ip() {
  echo "[pack:origin-ip] Installing pinned origin-IP exposure tools..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update && apt-get install -y --no-install-recommends git
  python3 -m venv /opt/origin-venv
  /opt/origin-venv/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 \
    "requests>=2.32,<3" "dnspython>=2.7,<3" "colorama>=0.4.6,<1" \
    "pyfiglet>=1.0,<2" "tqdm>=4.66,<5" "ipwhois>=1.2,<2" \
    "prettytable>=3.10,<4" "beautifulsoup4>=4.12,<5" "cryptography>=43"
  mkdir -p /opt/origin-tools
  clone_pinned /opt/origin-tools/origin-ip-bypass https://github.com/MalikHamza7/Origin-Ip-Bypass.git "$OIB_COMMIT"
  clone_pinned /opt/origin-tools/zano-cfleak      https://github.com/zanosecurity/Zano-CFLeak.git     "$ZANO_COMMIT"
  clone_pinned /opt/origin-tools/cloudrip         https://github.com/moscovium-mc/CloudRip.git        "$CLOUDRIP_COMMIT"
  clone_pinned /opt/origin-tools/cloakquest3r     https://github.com/spyboy-productions/CloakQuest3r.git "$CLOAK_COMMIT"
  chmod -R a+rX /opt/origin-venv /opt/origin-tools
  printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/zano-cfleak/zanocfleak.py "$@"\n' > /usr/local/bin/zano-cfleak
  printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/cloudrip/cloudrip.py "$@"\n' > /usr/local/bin/cloudrip
  printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/cloakquest3r/cloakquest3r.py "$@"\n' > /usr/local/bin/cloakquest3r
  printf '#!/bin/sh\nexec /opt/origin-venv/bin/python /opt/origin-tools/origin-ip-bypass/main.py "$@"\n' > /usr/local/bin/origin-ip-bypass
  chmod 0755 /usr/local/bin/zano-cfleak /usr/local/bin/cloudrip /usr/local/bin/cloakquest3r /usr/local/bin/origin-ip-bypass
  apt-get purge -y --auto-remove git || true
  rm -rf /var/lib/apt/lists/*
}

install_bbot() {
  echo "[pack:bbot] Installing bbot==${BBOT_VERSION}..."
  python3 -m venv /opt/bbot
  /opt/bbot/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 "bbot==${BBOT_VERSION}"
  ln -sf /opt/bbot/bin/bbot /usr/local/bin/bbot
  chmod -R a+rX /opt/bbot
}

install_skill() {
  echo "[pack:skill] Installing gitleaks, trufflehog, feroxbuster, testssl.sh..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update && apt-get install -y --no-install-recommends bsdmainutils procps
  local gl_arch th_arch fb_arch
  if [[ "$ARCH" == "amd64" ]]; then
    gl_arch="x64"; th_arch="amd64"; fb_arch="x86_64"
  else
    gl_arch="arm64"; th_arch="arm64"; fb_arch="aarch64"
  fi
  fetch_file "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz" \
    /tmp/gitleaks.tgz "$(pick_sha "${GITLEAKS_SHA256:-}" "$GITLEAKS_SHA256_AMD64" "$GITLEAKS_SHA256_ARM64")"
  tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks && chmod 0755 /usr/local/bin/gitleaks && rm -f /tmp/gitleaks.tgz

  fetch_file "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${th_arch}.tar.gz" \
    /tmp/trufflehog.tgz "$(pick_sha "${TRUFFLEHOG_SHA256:-}" "$TRUFFLEHOG_SHA256_AMD64" "$TRUFFLEHOG_SHA256_ARM64")"
  tar -xzf /tmp/trufflehog.tgz -C /usr/local/bin trufflehog && chmod 0755 /usr/local/bin/trufflehog && rm -f /tmp/trufflehog.tgz

  fetch_file "https://github.com/epi052/feroxbuster/releases/download/v${FEROXBUSTER_VERSION}/${fb_arch}-linux-feroxbuster.zip" \
    /tmp/ferox.zip "$(pick_sha "${FEROXBUSTER_SHA256:-}" "$FEROXBUSTER_SHA256_AMD64" "$FEROXBUSTER_SHA256_ARM64")"
  unzip -o /tmp/ferox.zip -d /usr/local/bin feroxbuster && chmod 0755 /usr/local/bin/feroxbuster && rm -f /tmp/ferox.zip

  fetch_file "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz" \
    /tmp/testssl.tgz "${TESTSSL_SHA256}"
  rm -rf /opt/testssl.sh && mkdir -p /opt/testssl.sh
  tar -xzf /tmp/testssl.tgz --strip-components=1 -C /opt/testssl.sh && rm -f /tmp/testssl.tgz
  chmod -R a+rX /opt/testssl.sh && chmod 0755 /opt/testssl.sh/testssl.sh
  ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh
  ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl
  rm -rf /var/lib/apt/lists/*
}

install_devsecops() {
  echo "[pack:devsecops] Installing trivy, syft, semgrep==${SEMGREP_VERSION}..."
  local tv_arch sy_arch
  if [[ "$ARCH" == "amd64" ]]; then
    tv_arch="64bit"; sy_arch="amd64"
  else
    tv_arch="ARM64"; sy_arch="arm64"
  fi
  fetch_file "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${tv_arch}.tar.gz" \
    /tmp/trivy.tgz "$(pick_sha "${TRIVY_SHA256:-}" "$TRIVY_SHA256_AMD64" "$TRIVY_SHA256_ARM64")"
  tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy && chmod 0755 /usr/local/bin/trivy && rm -f /tmp/trivy.tgz

  fetch_file "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${sy_arch}.tar.gz" \
    /tmp/syft.tgz "$(pick_sha "${SYFT_SHA256:-}" "$SYFT_SHA256_AMD64" "$SYFT_SHA256_ARM64")"
  tar -xzf /tmp/syft.tgz -C /usr/local/bin syft && chmod 0755 /usr/local/bin/syft && rm -f /tmp/syft.tgz

  python3 -m venv /opt/semgrep
  /opt/semgrep/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 "semgrep==${SEMGREP_VERSION}"
  ln -sf /opt/semgrep/bin/semgrep /usr/local/bin/semgrep
  chmod -R a+rX /opt/semgrep
}

install_cloud_iac() {
  echo "[pack:cloud-iac] Installing osv-scanner, grpcurl, websocat, checkov==${CHECKOV_VERSION}..."
  local grpc_arch ws_file
  if [[ "$ARCH" == "amd64" ]]; then
    grpc_arch="x86_64"; ws_file="websocat.x86_64-unknown-linux-musl"
  else
    grpc_arch="arm64"; ws_file="websocat_max.aarch64-unknown-linux-musl"
  fi
  fetch_file "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${ARCH}" \
    /tmp/osv-scanner "$(pick_sha "${OSV_SCANNER_SHA256:-}" "$OSV_SCANNER_SHA256_AMD64" "$OSV_SCANNER_SHA256_ARM64")"
  install -m 0755 /tmp/osv-scanner /usr/local/bin/osv-scanner && rm -f /tmp/osv-scanner

  fetch_file "https://github.com/fullstorydev/grpcurl/releases/download/v${GRPCURL_VERSION}/grpcurl_${GRPCURL_VERSION}_linux_${grpc_arch}.tar.gz" \
    /tmp/grpcurl.tgz "$(pick_sha "${GRPCURL_SHA256:-}" "$GRPCURL_SHA256_AMD64" "$GRPCURL_SHA256_ARM64")"
  tar -xzf /tmp/grpcurl.tgz -C /usr/local/bin grpcurl && chmod 0755 /usr/local/bin/grpcurl && rm -f /tmp/grpcurl.tgz

  fetch_file "https://github.com/vi/websocat/releases/download/v${WEBSOCAT_VERSION}/${ws_file}" \
    /tmp/websocat "$(pick_sha "${WEBSOCAT_SHA256:-}" "$WEBSOCAT_SHA256_AMD64" "$WEBSOCAT_SHA256_ARM64")"
  install -m 0755 /tmp/websocat /usr/local/bin/websocat && rm -f /tmp/websocat

  python3 -m venv /opt/checkov
  /opt/checkov/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 "checkov==${CHECKOV_VERSION}"
  ln -sf /opt/checkov/bin/checkov /usr/local/bin/checkov
  chmod -R a+rX /opt/checkov
}

install_cve() {
  echo "[pack:cve] Installing grype, pip-audit==${PIP_AUDIT_VERSION}..."
  fetch_file "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_${ARCH}.tar.gz" \
    /tmp/grype.tgz "$(pick_sha "${GRYPE_SHA256:-}" "$GRYPE_SHA256_AMD64" "$GRYPE_SHA256_ARM64")"
  tar -xzf /tmp/grype.tgz -C /usr/local/bin grype && chmod 0755 /usr/local/bin/grype && rm -f /tmp/grype.tgz

  python3 -m venv /opt/pip-audit
  /opt/pip-audit/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 "pip-audit==${PIP_AUDIT_VERSION}"
  ln -sf /opt/pip-audit/bin/pip-audit /usr/local/bin/pip-audit
  chmod -R a+rX /opt/pip-audit
}

install_redteam_api() {
  echo "[pack:redteam-api] Installing kiterunner, jwt_tool (local mode), sslyze, schemathesis, dirsearch..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update && apt-get install -y --no-install-recommends git

  fetch_file "https://github.com/assetnote/kiterunner/releases/download/v${KITERUNNER_VERSION}/kiterunner_${KITERUNNER_VERSION}_linux_${ARCH}.tar.gz" \
    /tmp/kr.tgz "$(pick_sha "${KITERUNNER_SHA256:-}" "$KITERUNNER_SHA256_AMD64" "$KITERUNNER_SHA256_ARM64")"
  extract_bin /tmp/kr.tgz kr

  clone_pinned /opt/jwt_tool https://github.com/ticarpi/jwt_tool.git "$JWT_TOOL_COMMIT"
  python3 -m venv /opt/redteam-api-venv
  /opt/redteam-api-venv/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 \
    "sslyze==${SSLYZE_VERSION}" \
    "schemathesis==${SCHEMATHESIS_VERSION}" \
    "termcolor>=2.4,<4" "cprint>=1.2,<2" "pycryptodomex>=3.20,<4" "requests>=2.32,<3" "ratelimit>=2.2,<3"
  ln -sf /opt/redteam-api-venv/bin/sslyze /usr/local/bin/sslyze
  ln -sf /opt/redteam-api-venv/bin/schemathesis /usr/local/bin/schemathesis

  clone_pinned /opt/dirsearch https://github.com/maurosoria/dirsearch.git "$DIRSEARCH_TAG"
  /opt/redteam-api-venv/bin/pip install --no-cache-dir --default-timeout=120 --retries 5 /opt/dirsearch
  ln -sf /opt/redteam-api-venv/bin/dirsearch /usr/local/bin/dirsearch

  # jwt_tool wrapper keeps output clean and documents local/authorized usage.
  printf '#!/bin/sh\nexec /opt/redteam-api-venv/bin/python /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool
  chmod 0755 /usr/local/bin/jwt_tool
  chmod -R a+rX /opt/redteam-api-venv /opt/jwt_tool /opt/dirsearch

  apt-get purge -y --auto-remove git || true
  rm -rf /var/lib/apt/lists/*
}

install_cicd_iac() {
  echo "[pack:cicd-iac] Installing actionlint, zizmor, hadolint, conftest, cosign, yq..."
  local hl_arch cf_arch zm_arch
  if [[ "$ARCH" == "amd64" ]]; then
    hl_arch="x86_64"; cf_arch="x86_64"; zm_arch="x86_64-unknown-linux-gnu"
  else
    hl_arch="arm64"; cf_arch="arm64"; zm_arch="aarch64-unknown-linux-gnu"
  fi
  fetch_file "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_${ARCH}.tar.gz" \
    /tmp/actionlint.tgz "$(pick_sha "${ACTIONLINT_SHA256:-}" "$ACTIONLINT_SHA256_AMD64" "$ACTIONLINT_SHA256_ARM64")"
  extract_bin /tmp/actionlint.tgz actionlint

  fetch_file "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-${zm_arch}.tar.gz" \
    /tmp/zizmor.tgz "$(pick_sha "${ZIZMOR_SHA256:-}" "$ZIZMOR_SHA256_AMD64" "$ZIZMOR_SHA256_ARM64")"
  extract_bin /tmp/zizmor.tgz zizmor

  fetch_file "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-${hl_arch}" \
    /tmp/hadolint "$(pick_sha "${HADOLINT_SHA256:-}" "$HADOLINT_SHA256_AMD64" "$HADOLINT_SHA256_ARM64")"
  install -m 0755 /tmp/hadolint /usr/local/bin/hadolint && rm -f /tmp/hadolint

  fetch_file "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_${cf_arch}.tar.gz" \
    /tmp/conftest.tgz "$(pick_sha "${CONFTEST_SHA256:-}" "$CONFTEST_SHA256_AMD64" "$CONFTEST_SHA256_ARM64")"
  extract_bin /tmp/conftest.tgz conftest

  fetch_file "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-${ARCH}" \
    /tmp/cosign "$(pick_sha "${COSIGN_SHA256:-}" "$COSIGN_SHA256_AMD64" "$COSIGN_SHA256_ARM64")"
  install -m 0755 /tmp/cosign /usr/local/bin/cosign && rm -f /tmp/cosign

  fetch_file "https://github.com/mikefarah/yq/releases/download/v${YQ_VERSION}/yq_linux_${ARCH}" \
    /tmp/yq "$(pick_sha "${YQ_SHA256:-}" "$YQ_SHA256_AMD64" "$YQ_SHA256_ARM64")"
  install -m 0755 /tmp/yq /usr/local/bin/yq && rm -f /tmp/yq
}

for pack in "${PACKS[@]}"; do
  case "$pack" in
    web-recon)   install_web_recon ;;
    origin-ip)   install_origin_ip ;;
    bbot)        install_bbot ;;
    skill)       install_skill ;;
    devsecops)   install_devsecops ;;
    cloud-iac)   install_cloud_iac ;;
    cve)         install_cve ;;
    redteam-api) install_redteam_api ;;
    cicd-iac)    install_cicd_iac ;;
    *) echo "ERROR: unknown pack: $pack" >&2; exit 1 ;;
  esac
done
