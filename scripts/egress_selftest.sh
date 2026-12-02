#!/usr/bin/env bash
# Prove the scan-stage isolation works: inside run_offline.sh, DNS, HTTPS and a
# direct-IP connection must all FAIL. Writes evidence JSON to $1.
# The probe tries to behave like a malicious scanner (plan sections 4.3, 19.3).
set -uo pipefail
out="${1:?usage: egress_selftest.sh <output.json>}"
here="$(cd "$(dirname "$0")" && pwd)"

probe() { # name, command...
  local name="$1"; shift
  if "$here/run_offline.sh" "$@" >/dev/null 2>&1; then
    echo "\"$name\": \"REACHED_NETWORK\""
  else
    echo "\"$name\": \"blocked\""
  fi
}

control() { # same command with network, to prove the probe itself works
  if "$@" >/dev/null 2>&1; then echo "reachable"; else echo "unreachable"; fi
}

dns="$(probe dns getent hosts example.com)"
http="$(probe http curl -sS -m 8 -o /dev/null https://example.com)"
ip="$(probe direct_ip curl -sS -m 8 -o /dev/null https://1.1.1.1)"
ctl_http="$(control curl -sS -m 8 -o /dev/null https://example.com)"

mkdir -p "$(dirname "$out")"
cat > "$out" <<EOF
{
  "test": "scan-stage-egress",
  $dns,
  $http,
  $ip,
  "control_network_on_https": "$ctl_http"
}
EOF
cat "$out"
if grep -q REACHED_NETWORK "$out"; then
  echo "EGRESS TEST FAILED: scan stage can reach the network" >&2
  exit 1
fi
if [ "$ctl_http" != "reachable" ]; then
  echo "EGRESS TEST INVALID: control request with network on also failed" >&2
  exit 1
fi
echo "egress test passed"
