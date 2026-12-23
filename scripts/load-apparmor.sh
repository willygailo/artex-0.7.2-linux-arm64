#!/usr/bin/env bash
# Loads the optional least-privilege AppArmor profile on Linux hosts with AppArmor enabled.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE="$ROOT_DIR/deploy/apparmor/artex-profile"

if ! command -v apparmor_parser >/dev/null 2>&1; then
  echo "[WARN] apparmor_parser not installed on this host." >&2
  exit 1
fi
if [[ ! -f "$PROFILE" ]]; then
  echo "[FAIL] Missing profile: $PROFILE" >&2
  exit 1
fi

echo "Validating syntax of $PROFILE..."
apparmor_parser -Q -p "$PROFILE" >/dev/null
echo "[PASS] Syntax valid."

if [[ "${1:-}" == "--load" ]]; then
  sudo apparmor_parser -r -W "$PROFILE"
  echo "[PASS] Loaded artex-container profile. Add 'apparmor=artex-container' to security_opt in Compose."
else
  echo "Run '$0 --load' (with sudo) to install the profile into the kernel."
fi
