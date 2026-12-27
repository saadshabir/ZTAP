#!/usr/bin/env bash
# Exercise the exec contract without a cluster.
set -euo pipefail
source .github/scripts/lib/deny-probe.sh

kubectl() {
  test "$*" = "-n ztap-smoke exec smoke-client -- /tmp/deny-probe -deny-target=10.0.0.2:8080 -source-port=18083 -request-timeout=3s" || return 1
  printf '%s\n' "$probe_reply"
  return "$exec_status"
}

probe_reply=connect_timeout_src_port=18083
exec_status=0
expect_deny_timeout 10.0.0.2 18083
exec_status=1
if expect_deny_timeout 10.0.0.2 18083; then
  echo "failed exec counted as denial" >&2
  exit 1
fi
exec_status=0
for probe_reply in "" ok connect_timeout_src_port=18080; do
  if expect_deny_timeout 10.0.0.2 18083 2>/dev/null; then
    echo "accepted unexpected probe reply: $probe_reply" >&2
    exit 1
  fi
done
