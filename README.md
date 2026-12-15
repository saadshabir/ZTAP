# ZTAP

ZTAP is an experimental Linux node agent that enforces a subset of Kubernetes
`NetworkPolicy` using eBPF and cgroup v2. It compiles IPv4 TCP and UDP rules
and applies each update atomically on the local node.

If the agent crashes, the kernel keeps enforcing the last committed policy.
An inherited guard blocks ordinary traffic to and from unclassified workloads
until the agent verifies their identities and publishes their classification.

| Guide | Contents |
| --- | --- |
| [Architecture](docs/architecture.md) | Workload identity, policy updates, failure handling, and recovery |
| [Deployment](docs/deployment.md) | Install, upgrade, inspect readiness and flows, troubleshoot, and remove the agent |
| [Policies](docs/policies.md) | Supported semantics, selector behavior, examples, and offline validation |
| [Development](docs/development.md) | Build, test, regenerate eBPF bindings, and contribute |
| [Performance evidence](docs/performance.md) | Startup, packet performance, restart continuity, and telemetry measurements |

## Architecture

Two DaemonSets run the same binary. The node initializer verifies bootstrap
identities and API endpoints. The agent watches Kubernetes, resolves local
containers to cgroups, and validates the compiled rules and workload owners
together. It prepares the next policy in an inactive slot, then switches the
active configuration in a single kernel update.

```mermaid
flowchart TD
    API[Kubernetes API] --> Init[Node initializer]
    Init -->|Verified bootstrap record| Startup[Agent startup and recovery]
    Startup -->|Establish protection| Guard
    API --> Watch[Agent informer caches]
    Watch --> Resolve[Resolve workloads and peers]
    Resolve --> Compile[Compile rules and validate owners]
    Compile --> Engine[Enforcement engine]
    Engine -->|Prepare inactive slot| Maps
    Engine -->|Publish when ready| Active
    subgraph Kernel[Linux kernel]
        Active[Active slot and policy epoch] --> Maps[Pinned policy maps]
        Maps --> Guard[Inherited workload guard]
        Maps --> Hooks[Per-container ingress and egress hooks]
        Hooks --> Ring[Flow ring buffer]
    end
    Ring --> Reader[Flow reader]
    Reader --> Flows[ztap flows]
    Reader --> Export[Optional OTLP/HTTP export]
```

## Enforcement guarantees

| Event | What happens on the node |
| --- | --- |
| Agent stops or loses API access | Pinned eBPF maps and links keep the last committed policy in force within the current kernel boot. Unseen Kubernetes changes have no effect. |
| A new ordinary workload starts under a guarded parent | The guard blocks ingress and egress until classification. Classified workloads without a matching policy retain default allow. |
| An update fails before publication | The previous policy stays active. A status error after publication leaves the new policy active. |
| The compiled rules, subjects, exceptions, and classifications are unchanged | The policy epoch stays the same, preserving existing reply state. |
| A compatible agent starts | It recovers pinned enforcement before synchronizing its Kubernetes caches. |
| The node reboots | Kernel state is lost. The optional systemd boot guard installs fresh protection before containerd and kubelet start. |

On first installation, gate workload traffic until the guard is in place and
workloads are classified. See [node coverage](docs/architecture.md#node-coverage-and-bootstrap),
[upgrade boundaries](docs/deployment.md#upgrade), and
[systemd reboot protection](docs/deployment.md#reboot-protection-on-systemd-nodes).

## Prerequisites

- Go `1.26.12` or a compatible newer toolchain with current security patches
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
ztap agent       reconcile Kubernetes NetworkPolicy on one Linux node
ztap boot-guard  install inherited protection before systemd starts the runtime
ztap node-init   authenticate node bootstrap identities and API endpoints
ztap cleanup     intentionally remove owned enforcement under the node lock
ztap preflight   check prerequisites or verify node coverage after rollout
ztap validate    validate native NetworkPolicy YAML offline
ztap flows       stream live eBPF flow events
ztap version     print build metadata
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

Follow the [installation guide](docs/deployment.md#install) to deploy the
[versioned image](docs/deployment.md#versioned-builds) and workload admission
policy. After both DaemonSets finish rolling out, check that every Linux node
has one Ready initializer and one Ready agent. Custom taints can leave a node
uncovered even when both rollouts succeed.

```sh
./bin/ztap preflight cluster --context YOUR_CONTEXT --verify-coverage
```

Repeat the coverage check after upgrades and when adding nodes.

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

## Testing and performance

The [Linux and Kubernetes tests](docs/development.md#test-layers) exercise
policy publication failures, agent crashes, replacement with a previous
compatible binary, and policy changes across multiple nodes. The
[continuity tests](docs/performance.md#restart-continuity-results) check
both that prohibited connections stay blocked and that allowed traffic
continues during outages.

The [performance harness](docs/performance.md#linux-performance-harness)
measures guarded installation, recovery, policy updates, and packet overhead
separately. The [performance guide](docs/performance.md) records the revisions
and environments behind the [startup benchmarks](docs/performance.md#local-startup-and-reconciliation-comparison)
and [flow export measurements](docs/performance.md#opentelemetry-decision-logs).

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
