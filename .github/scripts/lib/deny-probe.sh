#!/usr/bin/env bash
# Each denial uses a different explicit port below this Pod's ephemeral range.
# A failed exec, bind error or successful connection must fail the gate.
expect_deny_timeout() {
  local destination="$1" port="$2" result
  result="$(kubectl -n ztap-smoke exec smoke-client -- /tmp/deny-probe \
    -deny-target="$destination:8080" -source-port="$port" -request-timeout=3s)" || return 1
  if [ "$result" != "connect_timeout_src_port=$port" ]; then
    printf 'missing timeout observation for source port %s\n' "$port" >&2
    return 1
  fi
}
