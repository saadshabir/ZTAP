GO ?= go
GOCACHE ?= $(CURDIR)/.cache/go-build
GOLANGCI_LINT_CACHE ?= $(CURDIR)/.cache/golangci-lint
GOFLAGS ?= -buildvcs=false
VERSION ?= $(or $(shell git describe --tags --exact-match 2>/dev/null | LC_ALL=C awk '/^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$$/ && length() <= 128'),dev)
COMMIT ?= $(shell git rev-parse --verify HEAD 2>/dev/null || printf unknown)
IMAGE ?= ztap
SHA256SUM ?= $(or $(shell command -v sha256sum 2>/dev/null),shasum -a 256)
BUILD_LDFLAGS = -X github.com/saadshabir/ZTAP/internal/cli.BuildVersion=$(VERSION) -X github.com/saadshabir/ZTAP/internal/cli.buildCommit=$(COMMIT)
# Keep CI's explicit clang-18 spelling authoritative, while allowing the
# pinned Homebrew LLVM 18 installation used by macOS contributors to satisfy
# the same generated-code check without an extra environment override.
BPF2GO_CC ?= $(or $(shell command -v clang-18 2>/dev/null),$(wildcard /opt/homebrew/opt/llvm@18/bin/clang),$(wildcard /usr/local/opt/llvm@18/bin/clang),clang-18)
PHASE5_EVIDENCE_DIR ?= dist
PHASE5_EXPECTED_RUN_ID ?=
PHASE5_ENVIRONMENT_FILE ?=
PHASE5_EXPECTED_EBPF_ATTEMPT ?=
PHASE5_EXPECTED_MIGRATION_RUN_ID ?=
PHASE5_EXPECTED_COMMIT ?=
PHASE5_EXPECTED_REF ?=
PHASE5_EXPECTED_WORKFLOW_RUN_ID ?=
PHASE5_EXPECTED_WORKFLOW_EVENT ?=
PHASE5_EXPECTED_WORKFLOW_PATH ?=
PHASE5_EXPECTED_MIGRATION_BRANCH ?=
PHASE5_EXPECTED_ENVIRONMENT_ARCH ?=
PHASE5_HOSTED_EBPF_DIR ?=
PHASE5_HOSTED_CAPABILITY_DIR ?=
PHASE5_RUN_ID ?= $(if $(GITHUB_RUN_ID),github-$(GITHUB_RUN_ID)-$(GITHUB_SHA),local-$(shell date -u +%Y%m%dT%H%M%S)-$(shell printf '%s' "$$PPID"))
PHASE5_VERIFY_FLAGS = $(if $(filter 1,$(PHASE5_REQUIRE_CURRENT)),--current) $(if $(PHASE5_EXPECTED_RUN_ID),--run-id "$(PHASE5_EXPECTED_RUN_ID)") $(if $(PHASE5_ENVIRONMENT_FILE),--environment "$(PHASE5_ENVIRONMENT_FILE)") $(if $(PHASE5_EXPECTED_MIGRATION_RUN_ID),--migration-ci-run-id "$(PHASE5_EXPECTED_MIGRATION_RUN_ID)") $(if $(PHASE5_EXPECTED_EBPF_ATTEMPT),--ebpf-run-attempt "$(PHASE5_EXPECTED_EBPF_ATTEMPT)") $(if $(PHASE5_EXPECTED_COMMIT),--commit "$(PHASE5_EXPECTED_COMMIT)") $(if $(PHASE5_EXPECTED_REF),--ref "$(PHASE5_EXPECTED_REF)") $(if $(PHASE5_EXPECTED_WORKFLOW_RUN_ID),--workflow-run-id "$(PHASE5_EXPECTED_WORKFLOW_RUN_ID)") $(if $(PHASE5_EXPECTED_WORKFLOW_EVENT),--workflow-event "$(PHASE5_EXPECTED_WORKFLOW_EVENT)") $(if $(PHASE5_EXPECTED_WORKFLOW_PATH),--workflow-path "$(PHASE5_EXPECTED_WORKFLOW_PATH)") $(if $(PHASE5_EXPECTED_MIGRATION_BRANCH),--migration-ci-branch "$(PHASE5_EXPECTED_MIGRATION_BRANCH)") $(if $(PHASE5_EXPECTED_ENVIRONMENT_ARCH),--environment-arch "$(PHASE5_EXPECTED_ENVIRONMENT_ARCH)") $(if $(PHASE5_HOSTED_EBPF_DIR),--hosted-ebpf-dir "$(PHASE5_HOSTED_EBPF_DIR)") $(if $(PHASE5_HOSTED_CAPABILITY_DIR),--hosted-capability-dir "$(PHASE5_HOSTED_CAPABILITY_DIR)")

BIN_DIR := $(CURDIR)/bin
TOOLS_DIR := $(BIN_DIR)/tools
GOLANGCI_LINT_VERSION := v2.12.2
GOLANGCI_LINT := $(TOOLS_DIR)/golangci-lint
ACTIONLINT_VERSION := v1.7.12
ACTIONLINT := $(TOOLS_DIR)/actionlint
GOVULNCHECK_VERSION := v1.1.4
GOVULNCHECK := $(TOOLS_DIR)/govulncheck
# Defer the source tree walk until fmt-check needs the file list.
GO_FILES = $(shell find . \( -path './vendor' -o -path './.cache' \
	-o -path './bin' -o -path './dist' -o -path './.git' \) -prune \
	-o -type f -name '*.go' -print)

.PHONY: build release-binaries test vet fmt-check actionlint lint vulncheck check generate check-generated integration performance verify-performance docker clean clean-build-cache clean-tools clean-test-outputs

build:
	@mkdir -p "$(BIN_DIR)"
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) build -trimpath -ldflags "$(BUILD_LDFLAGS)" -o "$(BIN_DIR)/ztap" ./cmd/ztap

release-binaries:
	@mkdir -p "dist/release/$(VERSION)"
	@set -eu; for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH="$$arch" GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" \
			$(GO) build -buildvcs=false -trimpath -ldflags "-s -w $(BUILD_LDFLAGS)" \
			-o "dist/release/$(VERSION)/ztap-$(VERSION)-linux-$$arch" ./cmd/ztap; \
	done
	cd "dist/release/$(VERSION)" && $(SHA256SUM) "ztap-$(VERSION)-linux-amd64" "ztap-$(VERSION)-linux-arm64" > SHA256SUMS

test:
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) test -race ./...

vet:
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) vet ./...

fmt-check:
	@unformatted="$$(gofmt -l $(GO_FILES))" || exit 1; \
	if [ -n "$$unformatted" ]; then \
		printf '%s\n' "$$unformatted"; \
		exit 1; \
	fi

$(GOLANGCI_LINT):
	@mkdir -p "$(TOOLS_DIR)"
	GOBIN="$(TOOLS_DIR)" GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

$(ACTIONLINT):
	@mkdir -p "$(TOOLS_DIR)"
	GOBIN="$(TOOLS_DIR)" GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) install github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION)

actionlint: $(ACTIONLINT)
	"$(ACTIONLINT)" .github/workflows/*.yml

lint: fmt-check $(GOLANGCI_LINT) $(ACTIONLINT)
	GOCACHE="$(GOCACHE)" GOLANGCI_LINT_CACHE="$(GOLANGCI_LINT_CACHE)" GOFLAGS="$(GOFLAGS)" "$(GOLANGCI_LINT)" run --timeout=5m
	"$(ACTIONLINT)" .github/workflows/*.yml

$(GOVULNCHECK):
	@mkdir -p "$(TOOLS_DIR)"
	GOBIN="$(TOOLS_DIR)" GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

vulncheck: $(GOVULNCHECK)
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" "$(GOVULNCHECK)" ./...

check: build test vet lint vulncheck

generate:
	BPF2GO_CC="$(BPF2GO_CC)" GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) generate ./internal/enforcer/...

check-generated:
	BPF2GO_CC="$(BPF2GO_CC)" GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) run ./tools/bpfgen -check

integration:
	@test "$$($(GO) env GOOS)" = linux || { printf '%s\n' 'integration requires Linux'; exit 2; }
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) vet -tags=integration ./internal/enforcer/... ./internal/agent/... ./internal/node/... ./internal/cli/... ./internal/telemetry/...
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) test -race -tags=integration ./internal/enforcer/... ./internal/agent/... ./internal/node/... ./internal/cli/... ./internal/telemetry/...

# Opt-in research fixture. Only the two compiled inputs enter the container.
.PHONY: phase6
phase6: check-generated
	@set -eu; mkdir -p .cache; \
		dir=$$(mktemp -d "$(CURDIR)/.cache/phase6.XXXXXXXX"); \
		trap 'rm -f "$$dir/inherited.o" "$$dir/probe"; rmdir "$$dir"' EXIT; \
		"$(BPF2GO_CC)" -O2 -g -target bpfel -c bpf/tests/phase6/inherited.c -o "$$dir/inherited.o"; \
		GOOS=linux CGO_ENABLED=0 GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" \
			$(GO) test -c -tags=integration,phase6 -o "$$dir/probe" ./internal/enforcer; \
		docker run --rm --privileged --network none --cgroupns=private \
			-v "$$dir:/trial:ro" busybox:1.36.1 sh -ec \
			'mount -t bpf bpf /sys/fs/bpf; uname -rm; ZTAP_PHASE6_OBJECT=/trial/inherited.o /trial/probe -test.v -test.run "^TestPhase6Inherited$$" -test.timeout 120s'

performance:
	@test "$$($(GO) env GOOS)" = linux || { printf '%s\n' 'performance requires Linux'; exit 2; }
	@if [ -L "$(CURDIR)/dist" ]; then printf '%s\n' 'performance evidence directory must not be a symlink' >&2; exit 1; fi
	@if [ -e "$(CURDIR)/dist" ] && [ ! -d "$(CURDIR)/dist" ]; then printf '%s\n' 'performance evidence path must be a directory' >&2; exit 1; fi
	@mkdir -p "$(CURDIR)/dist"
	rm -f -- \
		"$(CURDIR)/dist/phase5-performance.json" \
		"$(CURDIR)/dist/phase5-flow.json" \
		"$(CURDIR)/dist/phase5-packet.json" \
		"$(CURDIR)/dist/phase5-agent.json" \
		"$(CURDIR)/dist/phase5-agent-event.json" \
		"$(CURDIR)/dist/phase5-agent-pod-start.json" \
		"$(CURDIR)/dist/phase5-agent-restart.json" \
		"$(CURDIR)/dist/phase5-agent-crash.json" \
		"$(CURDIR)/dist/phase5-agent-resource.json" \
		"$(CURDIR)/dist/phase5-agent-reconcile.json"
	GOMAXPROCS=2 GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" ZTAP_PHASE5_REVISION="$(COMMIT)" ZTAP_PHASE5_PERFORMANCE=1 ZTAP_PHASE5_RUN_ID="$(PHASE5_RUN_ID)" \
	ZTAP_PHASE5_PERFORMANCE_OUTPUT="$(CURDIR)/dist/phase5-performance.json" \
	ZTAP_PHASE5_FLOW_OUTPUT="$(CURDIR)/dist/phase5-flow.json" \
	ZTAP_PHASE5_PACKET_OUTPUT="$(CURDIR)/dist/phase5-packet.json" \
	$(GO) test -count=1 -tags=integration -run '^TestPhase5(ReferenceFixtureApply|FlowAccounting|PacketAndTCPPerformance)$$' -timeout=10m -v ./internal/enforcer
	GOMAXPROCS=2 GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" ZTAP_PHASE5_REVISION="$(COMMIT)" ZTAP_PHASE5_PERFORMANCE=1 ZTAP_PHASE5_RUN_ID="$(PHASE5_RUN_ID)" \
	ZTAP_PHASE5_AGENT_OUTPUT="$(CURDIR)/dist/phase5-agent.json" \
	ZTAP_PHASE5_AGENT_EVENT_OUTPUT="$(CURDIR)/dist/phase5-agent-event.json" \
	ZTAP_PHASE5_AGENT_POD_START_OUTPUT="$(CURDIR)/dist/phase5-agent-pod-start.json" \
	ZTAP_PHASE5_AGENT_RESTART_OUTPUT="$(CURDIR)/dist/phase5-agent-restart.json" \
	ZTAP_PHASE5_AGENT_CRASH_OUTPUT="$(CURDIR)/dist/phase5-agent-crash.json" \
	ZTAP_PHASE5_AGENT_RESOURCE_OUTPUT="$(CURDIR)/dist/phase5-agent-resource.json" \
	ZTAP_PHASE5_AGENT_RECONCILE_OUTPUT="$(CURDIR)/dist/phase5-agent-reconcile.json" \
	$(GO) test -count=1 -tags=integration -run '^TestPhase5Agent(Reconciliation|Activation|EventActivation|PodStartClassification|RestartContinuity|CrashContinuity|ResourceUsage)$$' -timeout=10m -v ./internal/agent

verify-performance:
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) run ./tools/phase5verify --dir "$(PHASE5_EVIDENCE_DIR)" $(PHASE5_VERIFY_FLAGS)

docker:
	docker build --build-arg ZTAP_VERSION="$(VERSION)" --build-arg ZTAP_COMMIT="$(COMMIT)" -t "$(IMAGE):$(VERSION)" .

clean-build-cache:
	GOCACHE="$(GOCACHE)" GOFLAGS="$(GOFLAGS)" $(GO) clean -cache

clean-tools:
	rm -rf -- "$(TOOLS_DIR)"

# Evidence in dist and .cache is retained, including the dist/go.mod boundary
# that excludes archived sources from Go package discovery. New disposable
# test output belongs in .cache/test-output.
clean-test-outputs:
	rm -f -- ./ztap ./bpfgen ./*.exe ./*.test ./coverage*.out ./coverage.html
	rm -rf -- ./.cache/test-output ./.pytest_cache ./.ruff_cache

clean: clean-build-cache clean-tools clean-test-outputs
	rm -f -- "$(BIN_DIR)/ztap"
	$(MAKE) -C bpf clean
