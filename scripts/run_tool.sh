#!/usr/bin/env bash
# Run one scanner and record exactly what happened, for the report.
#
# Usage:
#   run_tool.sh <tool> <version> <ok_exit_codes> <network> <output_file> <stdout_mode> -- <command...>
#     network:     offline   = run inside run_offline.sh (no network namespace)
#                  online    = network allowed (documented limitation for that tool)
#                  container = command starts its own container with --network none
#     output_file: file name inside $RAW_DIR/<tool>/
#     stdout_mode: capture = stdout is the result file; file = the tool writes output_file itself
#
# Writes $RAW_DIR/<tool>/{<output_file>, stderr.txt, status.json}. Never fails the
# step: the gate decides from status.json, so a crash is visible and blocks.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tool="$1"; version="$2"; okc="$3"; net="$4"; outname="$5"; mode="$6"; shift 6
[ "${1:-}" = "--" ] && shift
raw="${RAW_DIR:-out/Report/raw}"
dir="$raw/$tool"
mkdir -p "$dir"
out="$dir/$outname"
started="$(date -u +%s)"

case "$net" in
  offline) prefix=("$here/run_offline.sh") ;;
  online|container) prefix=() ;;
  *) echo "bad network mode $net" >&2; exit 2 ;;
esac

rc=0
if [ "$mode" = "capture" ]; then
  ${prefix[@]+"${prefix[@]}"} "$@" > "$out" 2> "$dir/stderr.txt" || rc=$?
else
  ${prefix[@]+"${prefix[@]}"} "$@" > "$dir/stdout.txt" 2> "$dir/stderr.txt" || rc=$?
fi

# keep logs small and never let them hold more than the tail
for f in "$dir/stderr.txt" "$dir/stdout.txt"; do
  if [ -f "$f" ] && [ "$(wc -c < "$f")" -gt 200000 ]; then
    tail -c 200000 "$f" > "$f.tail" && mv "$f.tail" "$f"
  fi
done

TOOL_STARTED="$started" TOOL_NETWORK="$net" TOOL_COMMAND="$*" \
  python3 "$here/write_status.py" "$dir/status.json" "$tool" "$version" "$rc" "$out" "$okc" "${TOOL_NOTE:-}"
exit 0
