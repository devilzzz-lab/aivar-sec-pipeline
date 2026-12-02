#!/usr/bin/env bash
# Copy the code under test into a clean scan directory.
#   - never copies .git (history is not scanned in PR runs, see report limitations)
#   - never copies config/osv-bootstrap (trusted synthetic project for DB download)
#   - leaves out tests/cases (test-case sources) unless SCAN_TEST_CASES=true,
#     which only a manual workflow_dispatch can set. Test PRs copy a case into
#     demo/<case>/, which IS scanned.
#   - symlinks are copied as links but never followed (rsync -a without -L)
# Usage: prepare_scan_src.sh <target_dir> <scan_dir>
set -euo pipefail
src="${1:?target dir}"; dst="${2:?scan dir}"
case "${SCAN_TEST_CASES:-false}" in
  true|false) ;;
  *) echo "SCAN_TEST_CASES must be 'true' or 'false'" >&2; exit 2 ;;
esac
rm -rf "$dst"; mkdir -p "$dst"
args=(-a --exclude='/.git' --exclude='/config/osv-bootstrap')
if [ "${SCAN_TEST_CASES:-false}" != "true" ]; then
  args+=(--exclude='/tests/cases')
fi
rsync "${args[@]}" "$src"/ "$dst"/
# Remove symlinks that point outside the scan directory.
find "$dst" -type l | while IFS= read -r l; do
  t="$(readlink -f "$l" || true)"
  case "$t" in
    "$(readlink -f "$dst")"/*) ;;
    *) echo "removing symlink escaping scan dir: ${l#"$dst"/}" >&2; rm -f "$l" ;;
  esac
done
echo "scan source prepared: $(find "$dst" -type f | wc -l) files (test cases included: ${SCAN_TEST_CASES:-false})"
