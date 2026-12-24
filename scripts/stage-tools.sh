#!/usr/bin/env bash
# Reproducible local staging helper for the fast unified ARTEX Docker build.
# Compiles source-artex/ (with local Go + embedded UI) and copies available
# Linux recon binaries, nuclei-templates, and sqlmap into .docker-staging/.
#
# Usage:
#   ./scripts/stage-tools.sh                    # rebuild binary + stage tools
#   ./scripts/stage-tools.sh --with-frontend    # also rebuild Next.js static UI first
#   ./scripts/stage-tools.sh --binary-only      # only recompile source-artex binary
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$ROOT/.docker-staging"
WITH_FRONTEND=0
BINARY_ONLY=0
ARTEX_VERSION="${ARTEX_VERSION:-0.3.15-unified}"

for arg in "$@"; do
  case "$arg" in
    --with-frontend) WITH_FRONTEND=1 ;;
    --binary-only)   BINARY_ONLY=1 ;;
    -h|--help)
      sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown flag: $arg" >&2; exit 1 ;;
  esac
done

case "$(uname -m)" in
  x86_64|amd64)  GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) echo "Unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

mkdir -p "$STAGE/bin" "$STAGE/opt"

echo "[stage] Compiling source-artex (linux/${GOARCH}, version=${ARTEX_VERSION})..."
(
  cd "$ROOT/source-artex"
  if [[ "$WITH_FRONTEND" == "1" ]]; then
    ARTEX_OUTPUT="$STAGE/artex" ARTEX_BUILD_VERSION="$ARTEX_VERSION" ./build.sh --target "linux/${GOARCH}"
  else
    ARTEX_SKIP_FRONTEND=1 ARTEX_OUTPUT="$STAGE/artex" ARTEX_BUILD_VERSION="$ARTEX_VERSION" ./build.sh --target "linux/${GOARCH}"
  fi
)
chmod 0755 "$STAGE/artex"

if [[ "$BINARY_ONLY" == "1" ]]; then
  echo "[stage] Done (binary-only): $STAGE/artex"
  exit 0
fi

echo "[stage] Staging available local Linux recon binaries..."
CANDIDATES=(
  "$HOME/.pdtm/go/bin/subfinder"
  "$HOME/.pdtm/go/bin/httpx"
  "$HOME/.pdtm/go/bin/dnsx"
  "$HOME/.pdtm/go/bin/katana"
  "$HOME/.pdtm/go/bin/nuclei"
  "$HOME/.pdtm/go/bin/tlsx"
  "$HOME/.pdtm/go/bin/naabu"
  "$HOME/.pdtm/go/bin/cdncheck"
  "$HOME/.pdtm/go/bin/mapcidr"
  "$HOME/.pdtm/go/bin/asnmap"
  "$HOME/.pdtm/go/bin/alterx"
  "$HOME/.pdtm/go/bin/urlfinder"
  "$HOME/.pdtm/go/bin/interactsh-client"
  "/usr/bin/ffuf"
  "$HOME/go/bin/dalfox"
  "$HOME/go/bin/gau"
  "$HOME/go/bin/waybackurls"
  "$HOME/go/bin/assetfinder"
  "$HOME/go/bin/gospider"
  "$HOME/go/bin/hakrawler"
  "$HOME/go/bin/jsluice"
  "$HOME/go/bin/qsreplace"
  "$HOME/go/bin/unfurl"
  "$HOME/go/bin/anew"
  "$HOME/go/bin/subzy"
  "$HOME/go/bin/favirecon"
  "$HOME/go/bin/mantra"
  "$HOME/go/bin/gobuster"
  "$HOME/go/bin/govulncheck"
)

copied=0
missing=0
missing_names=()
for src in "${CANDIDATES[@]}"; do
  if [[ -e "$src" ]]; then
    cp -L "$src" "$STAGE/bin/"
    chmod 0755 "$STAGE/bin/$(basename "$src")"
    copied=$((copied + 1))
  else
    missing=$((missing + 1))
    missing_names+=("$(basename "$src")")
  fi
done
echo "[stage] Binaries staged: ${copied} copied, ${missing} missing"
if [[ "${#missing_names[@]}" -gt 0 ]]; then
  echo "[stage] Missing local binaries: ${missing_names[*]}"
fi

if [[ -d "$HOME/nuclei-templates" ]]; then
  rm -rf "$STAGE/opt/nuclei-templates"
  cp -r "$HOME/nuclei-templates" "$STAGE/opt/nuclei-templates"
  chmod -R a+rX "$STAGE/opt/nuclei-templates"
  echo "[stage] Staged nuclei-templates"
else
  echo "[stage] WARN: $HOME/nuclei-templates not found" >&2
fi

if [[ -d "/usr/share/sqlmap" ]]; then
  rm -rf "$STAGE/opt/sqlmap"
  cp -r /usr/share/sqlmap "$STAGE/opt/sqlmap"
  chmod -R a+rX "$STAGE/opt/sqlmap"
  echo "[stage] Staged sqlmap"
else
  echo "[stage] WARN: /usr/share/sqlmap not found" >&2
fi

du -sh "$STAGE"
