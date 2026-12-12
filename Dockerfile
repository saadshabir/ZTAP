# Use the Docker Official Image; CI configures a Docker Hub cache mirror.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS go-modules

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64}

FROM go-modules AS go-source
COPY cmd/ztap/ ./cmd/ztap/
COPY internal/ ./internal/
# Key the dependency compilation layer on the packages the binary imports.
RUN go list -deps -f '{{if and .Module (not .Module.Main)}}{{.ImportPath}}{{end}}' ./cmd/ztap > /tmp/imports \
    && sort -u /tmp/imports > /tmp/dependencies

FROM go-modules AS go-deps
COPY --from=go-source /tmp/dependencies /tmp/dependencies
RUN xargs go build -trimpath < /tmp/dependencies

FROM go-source AS go-builder
ARG ZTAP_VERSION=dev
ARG ZTAP_COMMIT=unknown
# Seed fresh builders from the exportable layer. Warm builders also reuse local packages.
RUN --mount=type=cache,from=go-deps,source=/root/.cache/go-build,target=/root/.cache/go-build \
    go build -buildvcs=false -trimpath \
    -ldflags="-s -w -X github.com/saadshabir/ZTAP/internal/cli.BuildVersion=${ZTAP_VERSION} -X github.com/saadshabir/ZTAP/internal/cli.buildCommit=${ZTAP_COMMIT}" \
    -o /out/ztap ./cmd/ztap

FROM scratch
COPY --from=go-modules /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=go-builder /out/ztap /ztap

ARG ZTAP_VERSION=dev
ARG ZTAP_COMMIT=unknown

LABEL org.opencontainers.image.source="https://github.com/saadshabir/ZTAP" \
      org.opencontainers.image.title="ZTAP" \
      org.opencontainers.image.description="Linux eBPF enforcement for Kubernetes NetworkPolicy" \
      org.opencontainers.image.version="${ZTAP_VERSION}" \
      org.opencontainers.image.revision="${ZTAP_COMMIT}" \
      org.opencontainers.image.licenses="MIT"

EXPOSE 9090
ENTRYPOINT ["/ztap"]
