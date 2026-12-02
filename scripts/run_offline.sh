#!/usr/bin/env bash
# Run a command inside a fresh network namespace with no interfaces up.
# Used for the scan stage: a scanner that cannot reach the network cannot send
# the checked-out source or its own output anywhere.
#
# Needs sudo (GitHub-hosted Ubuntu runners provide it). The command is dropped
# back to the calling user and does not keep root.
set -euo pipefail
if [ "$#" -lt 1 ]; then
  echo "usage: run_offline.sh <command> [args...]" >&2
  exit 2
fi
exec sudo -n unshare --net -- \
  setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups --inh-caps=-all \
  env "PATH=$PATH" "HOME=$HOME" "$@"
