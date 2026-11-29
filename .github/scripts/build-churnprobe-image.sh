#!/usr/bin/env bash
# Build the probe once and include it in every test Pod's root filesystem.
set -euo pipefail
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
arch="${ZTAP_TEST_ARCH:-$(docker version --format '{{.Server.Arch}}')}"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$context/churnprobe" ./tools/churnprobe
docker build --platform "linux/$arch" -t ztap-churnprobe:test -f - "$context" <<'DOCKERFILE'
FROM docker.io/library/busybox:1.36.1
COPY --chmod=0755 churnprobe /usr/local/bin/churnprobe
DOCKERFILE
