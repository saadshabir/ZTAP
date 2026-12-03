# ZTAP

ZTAP is an experimental Linux node agent that enforces a subset of native
Kubernetes `NetworkPolicy`. It compiles IPv4 TCP and UDP rules and attaches
eBPF programs to container cgroups for ingress and egress enforcement. The
Kubernetes deployment uses one binary in two DaemonSets.

Pinned maps and links retain the last committed policy during agent outages
within the current kernel boot. An inherited guard blocks ordinary traffic
for unclassified workloads until the agent verifies their identities and
commits their classification. Compatible replacements recover pinned state
before synchronizing Kubernetes caches. The optional systemd boot guard
installs fresh protection before containerd and kubelet start after a reboot.
[Upgrade boundaries](docs/deployment.md#upgrade) ·
[Systemd reboot protection](docs/deployment.md#reboot-protection-on-systemd-nodes)

| Guide | Contents |
| --- | --- |
| [Deployment](docs/deployment.md) | Install, upgrade, inspect readiness and flows, troubleshoot, and remove the agent |
| [Policies](docs/policies.md) | Supported semantics, selector behavior, examples, and offline validation |
| [Development](docs/development.md) | Build, test, regenerate eBPF bindings, and contribute |
| [Performance evidence](docs/performance.md) | Startup, packet performance, restart continuity, and telemetry measurements |

## Architecture

```text
Kubernetes API -> agent: watch, resolve, compile -> eBPF policy hooks
                        |                                   |
                        v                                   v
                 health/readiness/metrics             flow ring buffer
                       :9090                          |              |
                                                      v              v
                                                ztap flows      OTLP/HTTP logs
                                                                (opt-in)
```

## Prerequisites

- Go `1.26.11` or a compatible newer toolchain with current security patches
  and `make` for local builds. Normal builds use the embedded eBPF objects.
- Linux amd64 or arm64 nodes with cgroup v2, bpffs, and containerd using the
  systemd cgroup driver for enforcement.
- `kubectl` access to a Kubernetes 1.36.x cluster with a CNI that leaves
  NetworkPolicy enforcement to ZTAP. CI runs on `kindest/node:v1.36.4`.
- Non-host-network workloads must drop `NET_RAW` or `ALL`, disable privilege
  escalation, and meet the other security settings enforced by the shipped
  admission policy. [Full deployment requirements](docs/deployment.md#requirements)

## Product surface

```text
ztap agent     reconcile Kubernetes NetworkPolicy on one Linux node
ztap boot-guard install inherited protection before systemd starts the runtime
ztap node-init authenticate node bootstrap identities and API endpoints
ztap cleanup   intentionally remove owned enforcement under the node lock
ztap preflight check cluster and node prerequisites before installation
ztap validate  validate native NetworkPolicy YAML offline
ztap flows     stream live eBPF flow events
ztap version   print build metadata
```

All commands accept `--log-level` (`debug`, `info`, `warn`, or `error`) and
`--log-format` (`json` or `text`). Use `ztap agent --help` for agent flags and
see the deployment guide for the exporter's environment variables.

## Quick start

### Validate a policy offline

Build a binary for your current host and validate policies from a file or
standard input.

```sh
git clone https://github.com/saadshabir/ZTAP.git
cd ZTAP
make build
./bin/ztap version
./bin/ztap validate --file examples/native/web-to-db.yaml
./bin/ztap validate --file - < examples/native/default-deny.yaml
```

`make build` writes `bin/ztap`. On macOS, use it for offline validation and
Kubernetes preflight. Node preflight and enforcement run on Linux.

### Try enforcement in kind

The demo creates a temporary cluster, runs preflight, and installs ZTAP. After
policy is applied, an HTTP request to TCP port 8080 succeeds and a request to
port 8081 is blocked. The script deletes the cluster on exit.
[Demo prerequisites](examples/kind-demo/README.md)

```sh
bash examples/kind-demo/run.sh
```

### Install on an existing cluster

Run cluster preflight from the installation workstation before applying the
manifest. Run `sudo ./ztap preflight node` with the matching Linux binary on
each target node. [Preflight and workload remediation](docs/deployment.md#preflight)

```sh
./bin/ztap preflight cluster --context YOUR_CONTEXT
```

The maintained manifest installs the node initializer, agent, and workload
admission policy. The deployment guide covers checksummed Linux binaries and
publishing an amd64/arm64 image to your registry.
[Versioned builds](docs/deployment.md#versioned-builds) ·
[Install the DaemonSets](docs/deployment.md#install)

## Flow diagnostics

On a Linux node with an active agent, stream live flow events as root.

```sh
sudo ./bin/ztap flows --output json
sudo ./bin/ztap flows --action blocked --direction egress
```

Enable `--otlp-flow-logs` on the agent to send flow events to a collector over
OTLP/HTTP. Both streams carry decisions from the per-container policy hooks.
The inherited guard records its blocks separately in the pinned `guard_blocks`
map. The agent exposes `/healthz`, `/readyz`, and `/metrics` on port `9090`,
including counters for dropped flow events.
[Live flow diagnostics](docs/deployment.md#live-flow-diagnostics) ·
[OpenTelemetry Collector and Loki example](examples/otel-flow-logs/)

## Measured Linux results

In a December 1, 2026 arm64 Linux comparison using a fake Kubernetes API and
real kernel enforcement, median agent activation fell from 212 ms to 109 ms.
The median time from an informer update to observation of the active policy
epoch stayed near 104 ms. A separate compiler benchmark with 250 Pods,
25 policies, and 2,500 rules fell from 717 µs to 341 µs. The comparison used
a candidate measured before the final Pod label index change.
[Startup and reconciliation measurements](docs/performance.md#local-startup-and-reconciliation-comparison)

The evidence guide documents these fixtures and records separate measurements
for packet overhead, restart continuity, and flow export.
[Historical reference results](docs/performance.md#historical-reference-results) ·
[Restart continuity results](docs/performance.md#restart-continuity-results) ·
[OpenTelemetry decision logs](docs/performance.md#opentelemetry-decision-logs)

## Supported policy model

ZTAP accepts native `networking.k8s.io/v1` `NetworkPolicy` with numeric ports,
inclusive ranges, named ports, Pod and namespace selectors, and explicit
IPv4 `ipBlock` peers. The agent resolves peers across the cluster and enforces
policies on local container cgroups. The agent reports rejected policies and
quarantines the affected local traffic directions.

The offline validator accepts the YAML files in the native policy examples.
[Example policies](examples/native) ·
[Supported-policy matrix](docs/policies.md#supported-policy-matrix)

## Development

```sh
make test
make vet
make lint
make vulncheck
make check-generated
```

`make check-generated` uses clang/LLVM 18 to regenerate and compare the Go
bindings and embedded compressed eBPF objects. The privileged Linux
integration gate needs bpffs, cgroup v2, and the capabilities to load and
attach eBPF programs. The Kubernetes acceptance gate runs in a disposable
kind cluster.

See [development](docs/development.md) for prerequisites and test layers.

## License

ZTAP uses the MIT license; see [`LICENSE`](LICENSE).
