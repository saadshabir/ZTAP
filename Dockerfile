# Use the Docker Official Image; CI configures a Docker Hub cache mirror.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS go-modules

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
