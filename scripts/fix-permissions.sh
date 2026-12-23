#!/usr/bin/env bash
# Read-only host volume permission checker for non-root ARTEX (UID/GID 10001).
# Prints exact remediation commands when ownership or modes drift.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_UID="${ARTEX_UID:-10001}"
TARGET_GID="${ARTEX_GID:-10001}"
errors=0

check_dir() {
  local dir="$1"
  local expected_mode="$2"
  if [[ ! -e "$dir" ]]; then
    printf '[WARN] Missing %s (will be created on first compose up)\n' "$dir"
    return
  fi
  local owner mode
  if ! owner="$(stat -c '%u:%g' "$dir" 2>/dev/null)"; then
    printf '[FAIL] Cannot stat %s (check host permissions)\n' "$dir" >&2
    errors=$((errors + 1))
    return
  fi
  mode="$(stat -c '%a' "$dir")"
  if [[ "$owner" != "${TARGET_UID}:${TARGET_GID}" ]]; then
    printf '[FAIL] %s owned by %s (expected %s:%s)\n' "$dir" "$owner" "$TARGET_UID" "$TARGET_GID" >&2
    printf '       Fix (stop containers first): sudo chown -R %s:%s %q\n' "$TARGET_UID" "$TARGET_GID" "$dir" >&2
    errors=$((errors + 1))
  else
    printf '[PASS] %s owner %s\n' "$dir" "$owner"
  fi
  if [[ -n "$expected_mode" && "$mode" != "$expected_mode" ]]; then
    printf '[WARN] %s mode is %s (recommended %s)\n' "$dir" "$mode" "$expected_mode"
  fi
}

check_dir "$ROOT_DIR/data/artex" "750"
check_dir "$ROOT_DIR/data/keys" "700"

if [[ "$errors" -gt 0 ]]; then
  printf 'Permission check finished with %d issue(s).\n' "$errors" >&2
  exit 1
fi
printf 'All ARTEX bind-mount permissions look consistent.\n'
