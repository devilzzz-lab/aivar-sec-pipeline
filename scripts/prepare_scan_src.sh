#!/usr/bin/env bash
# Copy the code under test into a clean scan directory.
#   - never copies config/osv-bootstrap (trusted synthetic project for DB download)
#   - never copies .git (history is not scanned in Phase 1, see report limitations)
#   - leaves out the intentionally vulnerable fixtures unless SCAN_FIXTURES=true
#     (only a manual workflow_dispatch can set that)
# Usage: prepare_scan_src.sh <target_dir> <scan_dir>
set -euo pipefail
src="${1:?target dir}"; dst="${2:?scan dir}"
case "${SCAN_FIXTURES:-false}" in
  true|false) ;;
  *) echo "SCAN_FIXTURES must be 'true' or 'false'" >&2; exit 2 ;;
esac
rm -rf "$dst"; mkdir -p "$dst"
if [ "${SCAN_FIXTURES:-false}" = "true" ]; then
  rsync -a --exclude='/.git' --exclude='/config/osv-bootstrap' "$src"/ "$dst"/
else
  rsync -a --exclude='/.git' --exclude='/config/osv-bootstrap' --exclude='/fixtures/intentionally-vulnerable' "$src"/ "$dst"/
fi
echo "scan source prepared: $(find "$dst" -type f | wc -l) files (fixtures included: ${SCAN_FIXTURES:-false})"
