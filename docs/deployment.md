# Deployment

ZTAP is deployed as an agent and a node initializer, using two Linux DaemonSets
and one runtime image. The maintained manifest is
[`deployments/kubernetes/ztap-agent.yaml`](../deployments/kubernetes/ztap-agent.yaml).
Its `ztap:dev` image matches `make docker VERSION=dev`. Load that image into a disposable
local cluster, or use a copy of the manifest with your registry image's digest.

## Requirements

- Linux nodes with cgroup v2 and a mounted bpffs at `/sys/fs/bpf`.
- Pinnable cgroup BPF links with reopen and in-place program replacement,
  inherited ingress/egress hooks, cgroup socket storage with listener cloning,
  and socket network-namespace cookies. Startup probes these capabilities.
  The restart tests ran on Linux `7.0.14-orbstack-00380-ga7e0a2dc9535`, arm64,
  with containerd `2.3.4` and Kubernetes `1.36.4`.
- containerd configured to use the systemd cgroup driver; cgroupfs, cgroup v1,
  Docker Engine, and CRI-O layouts are unsupported.
- Kubernetes 1.36.x (CI uses `kindest/node:v1.36.4`) with an IPv4 primary
  ClusterIP for the `default/kubernetes` Service and a CNI that does not
  enforce NetworkPolicy. ZTAP does not disable another NetworkPolicy
  implementation; running both produces intersected enforcement and is
  outside the supported deployment contract.
- Kubernetes access for the agent ServiceAccount to read Nodes, Namespaces,
  Pods, NetworkPolicies, and the `default/kubernetes` Endpoints object.
- Every non-host-network Pod in the cluster must explicitly drop `NET_RAW`
  (or `ALL`), set `allowPrivilegeEscalation: false`, and avoid privileged mode
  and added `NET_RAW` or `SYS_ADMIN`. This applies to regular, init, sidecar,
  and ephemeral containers, including non-host-network system workloads.
  The install manifest includes a cluster-wide, fail-closed
  `ValidatingAdmissionPolicy` and binding enforcing this prerequisite.
- Linux amd64 or arm64 nodes with the eBPF capabilities required by the
  kernel and runtime. The recorded reference kernel is `6.17.0-1022-azure`;
  see [the reference environment](performance.md#historical-reference-results).
- Docker with Buildx and `kubectl` on the machine used to build and install
  the agent; kind when loading an image into a disposable kind cluster.

The agent does not share the host network, PID, or IPC namespaces. It mounts
the host cgroup hierarchy read-only, while bpffs and `/run/ztap` are writable
for the engine's pinned state and process-owned runtime directory. It runs as
UID 0 without privileged mode or privilege escalation, drops all capabilities
first, and adds only `BPF`, `NET_ADMIN`, `PERFMON`, and `SYS_RESOURCE`. The root
filesystem is read-only.

`ztap-node-init` shares the node network namespace, drops **all** capabilities,
and mounts only the read-only cgroup hierarchy and `/run/ztap`. It authenticates
the Node and local host-network Pod identities with the Kubernetes API and
records the node socket namespace, supported cgroup parents, and verified
IPv4 TCP API endpoints in an owner-only bootstrap file. It requests only
host-network Pods assigned to its node, including Pending Pods. The agent
continues to watch Pods cluster-wide for policy resolution.

Each attempt has a one-minute context deadline for API and DNS operations.
If initial publication fails, the initializer exits so kubelet can restart
it. With `--stay`, it waits 30 seconds between completed attempts and
atomically publishes each successful refresh. Later failures leave the last
verified record in place. At startup the agent reads the latest verified peers
and grants its exact container cgroup access to those API endpoints before
classification. There is no namespace-wide workload bypass. For file- or
web-hosted static Pods, the agent verifies the mirror and config hash against
the runtime UID and uses the full container ID to locate its cgroup. The runtime
UID can be a kubelet-generated hash or an explicit canonical UUID. Keep both
DaemonSets and their downward-API `POD_UID` environment values.

## Preflight

From the installation workstation, replace `YOUR_CONTEXT` throughout this
guide with the kubeconfig context for the target cluster. Use that same
kubeconfig and context through upgrade, rollback, and removal.

```sh
make build
./bin/ztap preflight cluster --context YOUR_CONTEXT
```

This checks the admission-policy API, the API Service's primary ClusterIP,
Linux node architectures and reported container runtimes, and live Pods across
namespaces. It reads the shipped install objects and reviews the current
identity's permission to create missing objects or patch existing ones,
including authorization to grant the agent's RBAC. The audit also needs
cluster-wide Pod and Node list access and read access to `default/kubernetes`
in the Services API. Fix reported workloads and rerun before installing.
[Kubernetes RBAC rules for creating roles and bindings](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping)

On each target Linux node, run the matching Linux binary with node administrator
permissions.

```sh
sudo ./ztap preflight node
```

The node check verifies the cgroup v2 and bpffs mounts, supported Kubernetes
systemd cgroup parents, socket network-namespace cookies, and effective Linux
capabilities. For a fresh installation it checks that the guard hooks on
each Kubernetes cgroup parent have no direct BPF attachments. It loads the
shipped eBPF collection into the kernel verifier
and exercises link attachment, pinning, reopening, replacement, and child
inheritance using temporary allow-only links. It leaves the agent's pins and
workload policy untouched. Both preflight commands exit nonzero on a failed
check.

A host probe uses the host's permissions and seccomp profile. The demo also
runs the node probe in a temporary Pod with the agent's container security
context and read-only cgroup mount. In a Pod, `POD_UID` selects the probe's own
containerd cgroup and the probe skips the child-cgroup test. Confirm your CNI
configuration and any site-specific admission restrictions separately.

### Workload remediation

Update existing workload templates before installing the manifest. For each
container, the minimum packet-socket restriction is:

```yaml
securityContext:
  privileged: false
  allowPrivilegeEscalation: false
  capabilities:
    drop: [NET_RAW]
```

Admission checks future Pod creation and ephemeral-container updates; it does
not change existing Pods. Recreate existing unsafe Pods after updating their
templates. The agent also audits the current Pod snapshot and refuses to
report enforcement readiness when any non-terminal, non-host-network Pod
violates this prerequisite. Readiness does not retroactively prevent unsafe
existing Pods from sending traffic. Static Pods must satisfy the same
restriction in their node-local manifests because API admission cannot
control their creation.

This restriction is necessary because Linux `AF_PACKET` sockets bypass
`cgroup_skb` filtering. Host-network workloads remain outside ZTAP's subject
set. Administrators must retain the admission policy and binding while ZTAP
is deployed; removing them admits workloads that the packet hooks cannot
enforce.

The image is built `CGO_ENABLED=0` from `scratch`. It contains the ZTAP binary
and CA certificates only; use Kubernetes logs, probes, port forwarding, and
node diagnostics rather than expecting a shell inside the container.

The local `ztap:dev` tag is intended for disposable clusters. Use a digest
in the registry-backed manifest so each node runs the same source build.

## Install

The [kind demo](../examples/kind-demo/README.md) prepares and checks a disposable
cluster and exercises the shipped install manifest. For an existing cluster,
complete preflight, build or obtain a versioned image, and update both
DaemonSet image fields in a copy of the manifest to the registry's index digest.
Use the same context you checked.

```sh
kubectl --context YOUR_CONTEXT apply -f ztap-agent.yaml
kubectl --context YOUR_CONTEXT -n ztap-system rollout status daemonset/ztap-node-init --timeout=5m
kubectl --context YOUR_CONTEXT -n ztap-system rollout status daemonset/ztap-agent --timeout=5m
./bin/ztap preflight cluster --context YOUR_CONTEXT --verify-coverage
```

The coverage check requires exactly one Ready, running, non-terminating
Pod owned by each installed DaemonSet on every node labeled
`kubernetes.io/os=linux`. Run it again after upgrades and node additions.
The initializer tolerates all taints. The agent explicitly tolerates control-plane
and master NoSchedule taints, so a custom taint can leave a node with only
the initializer even when both rollouts succeed.

```sh
kubectl --context YOUR_CONTEXT get nodes -l kubernetes.io/os=linux -o wide
kubectl --context YOUR_CONTEXT -n ztap-system get pods -l 'app in (ztap-node-init,ztap-agent)' -o wide
```

The initializer's exec probe requires the current container's PID 1 to have
published successfully. Keep the image entry point and private PID namespace
when customizing the manifest. A failed refresh leaves it Ready. To see
the last successful publication time in UTC, choose the initializer Pod
on the node of interest and run the following command.

```sh
kubectl --context YOUR_CONTEXT -n ztap-system exec INITIALIZER_POD -- /ztap node-init --check-ready
```

Check for a Ready initializer and a Ready agent on each intended node,
including newly added nodes. Agent [readiness](#health-and-metrics) means
the agent applied a snapshot with no local quarantine. The agent can still be Ready while
the inherited guard blocks unclassified containers in unselected Pods.
Check `ztap_unresolved_running_containers` for pending cgroup lookups and
review the [bootstrap assumptions](architecture.md#node-coverage-and-bootstrap).

Then validate and apply your native NetworkPolicy documents.
[Policy examples](policies.md#examples)

For an existing compatible kind cluster named `ztap`, load the development
image and apply the original manifest. Run the same rollout checks with
`--context kind-ztap`.

```sh
make docker VERSION=dev
kind load docker-image ztap:dev --name ztap
kubectl --context kind-ztap apply -f deployments/kubernetes/ztap-agent.yaml
```

### Versioned builds

`make build` and `make docker` default to an image-tag-compatible exact Git
tag at HEAD, or `dev` between tags. Both embed the full HEAD commit, which
identifies the base revision when building with local edits. Override
`VERSION` and `COMMIT` to build from a source archive. The image stores the
same values in its OCI labels. Run `ztap version` to inspect a binary or use
`docker run --rm ztap:dev version` for a development image.

Produce checksummed Linux binaries from a tagged or clean checkout.

```sh
make release-binaries VERSION=v1.2.3
cd dist/release/v1.2.3
shasum -a 256 -c SHA256SUMS
```

The release target builds static Linux amd64 and arm64 executables. Use the same
Go toolchain and build inputs when reproducing their checksums.

#### Build your own image

From the repository root, publish to a registry reachable by your nodes.

```sh
version=v1.2.3
commit="$(git rev-parse --verify HEAD)"
image=your-registry/ztap
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-arg ZTAP_VERSION="$version" \
  --build-arg ZTAP_COMMIT="$commit" \
  --tag "$image:$version" \
  --push .
docker buildx imagetools inspect "$image:$version"
cp deployments/kubernetes/ztap-agent.yaml ztap-agent.yaml
```

Replace both instances of `ztap:dev` in `ztap-agent.yaml` with
`your-registry/ztap@sha256:<digest>`, using the index digest from
`imagetools inspect`. Then follow the install steps above.

## Upgrade

Keep the current digest-pinned manifest for rollback. Build and push the
updated image, set both DaemonSet images to the new digest in a copy of the
manifest, and check both rollouts.

```sh
kubectl --context YOUR_CONTEXT apply -f ztap-agent.yaml
kubectl --context YOUR_CONTEXT -n ztap-system rollout status daemonset/ztap-node-init --timeout=5m
kubectl --context YOUR_CONTEXT -n ztap-system rollout status daemonset/ztap-agent --timeout=5m
./bin/ztap preflight cluster --context YOUR_CONTEXT --verify-coverage
```

The rolling update uses `maxUnavailable: 1` and `maxSurge: 0`. Normal exit,
cancellation, SIGKILL, and a stale userspace heartbeat leave committed maps and
both directional links pinned. The replacement validates boot identity,
durable ABI **3**, packet semantics **2**, kernel object IDs, program map
references, link targets, and full workload ownership before adopting them.
Compatible programs replace pinned links in place; their old and new versions
must share semantics while directional updates coexist. ABI or ownership errors
preserve surviving enforcement and stop unsafe mutation.

During an outage, the contract is the **last committed snapshot**. Unobserved
policy, label, and peer-address changes cannot take effect. Every reconciliation
defers its complete candidate if a committed live identity is absent, pending,
or inconsistent, even after informer synchronization. Confirmed cgroup
termination or a verified change to unisolated policy permits cleanup. Unknown
descendants remain blocked in both directions until the atomic policy/class
commit; known unisolated containers resume NetworkPolicy default allow.

The first migration from the historical process-owned version requires drained
workloads or a maintenance traffic gate because that version detaches on exit.
The persistent engine starts with an empty pin directory for a fresh install
and requires valid durable ownership metadata to recover existing pins. Keep
workload traffic gated until the guard is installed and classification
completes. Persistent kernel objects cover one boot. The optional host startup
gate below installs fresh protection after each reboot.

The [restart evidence](performance.md#restart-continuity-results) records finite
Linux and deployed-agent tests with zero observed prohibited traffic; it is not
proof of every possible failure schedule.

### Reboot protection on systemd nodes

Install the [host units](../deployments/systemd/) on every protected node.
Use Kubernetes with the supported containerd systemd cgroup layout and the
packet-socket admission requirements above. The units cover `containerd.service`
and `kubelet.service`. If the node starts either through a differently named
service, adapt the corresponding drop-in. For a renamed kubelet unit, pass
`--kubelet-unit=NAME.service` to both the guard's `ExecStart` and kubelet's
guard check in `ExecStartPre`.

The boot guard runs as a host service before either runtime service starts.
It mounts bpffs when needed, verifies the kubelet command with systemd,
checks that both supported Kubernetes cgroup parents are empty, and pins
ingress, egress, and socket-namespace links. Kubelet repeats the command
check on each service start during the boot. The check uses systemd's
`busctl` with JSON output.
Failure keeps the dependent services stopped. It uses the host socket
namespace so newly created host-network sockets can bootstrap Kubernetes. The
agent still authenticates its node bootstrap and adopts the pinned guard before
publishing policy. Ordinary Pods start unclassified and receive and send
ordinary traffic only after the synchronized agent commits their policy or
unisolated classification. Plan for ordinary traffic to pause while Kubernetes
or its API is unavailable after reboot.

Drain an existing node before installing the gate and activate it on a
planned reboot. Draining leaves DaemonSet and static Pods on the node, and
containerd can leave their processes running when its service stops. The
reboot empties both Kubernetes cgroup subtrees before the guard runs.

Install the Linux binary and host units from the checkout. Merge the
supplied slice settings into any existing site-managed units for the same
names.

```sh
sudo install -m 0755 ./bin/ztap /usr/local/bin/ztap
for unit in kubepods.slice kubelet-kubepods.slice ztap-boot-guard.service; do
  sudo install -m 0644 "deployments/systemd/$unit" /etc/systemd/system/
done
for service in containerd kubelet; do
  sudo install -D -m 0644 "deployments/systemd/$service.service.d/50-ztap-boot-guard.conf" \
    "/etc/systemd/system/$service.service.d/50-ztap-boot-guard.conf"
done
```

Use `systemctl cat kubelet.service` to find the unit's effective
`ExecStart` line. In a later drop-in such as
`/etc/systemd/system/kubelet.service.d/60-ztap-cgroups.conf`, clear
`ExecStart`, copy the existing direct kubelet command with its absolute
executable path and arguments, and append the three literal cgroup flags
shown below. Keep them after any environment-expanded arguments so they
take precedence over settings in kubelet configuration files and other
arguments. Use `--cgroup-root=/` for `kubepods.slice` or
`--cgroup-root=/kubelet` for `kubelet.slice/kubelet-kubepods.slice`,
matching the node's existing configuration. This example uses kubeadm's
arguments.

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/kubelet $KUBELET_KUBECONFIG_ARGS $KUBELET_CONFIG_ARGS $KUBELET_KUBEADM_ARGS $KUBELET_EXTRA_ARGS --cgroup-driver=systemd --cgroups-per-qos=true --cgroup-root=/
```

Reboot the node, then verify that the guard and both services are active
before uncordoning it.

```sh
sudo systemctl reboot
# After reconnecting:
systemctl is-active ztap-boot-guard.service containerd.service kubelet.service
```

The runtime dependencies pull in the one-shot guard at each boot. After an
installation failure, inspect `journalctl -b -u ztap-boot-guard.service`,
correct the underlying error, and retry starting the runtime services.
If a failed cold start left a durable ownership journal with missing map
pins, run `sudo /usr/local/bin/ztap cleanup` while both runtime services
are stopped, then retry starting them with
`sudo systemctl start containerd.service kubelet.service`. Cleanup verifies
ownership of the surviving pins. A reboot also clears incomplete pins.
Keep the dependencies installed when upgrading the host binary and DaemonSet.
If intentionally removing reboot protection, drain the node before removing
the runtime drop-ins and follow the [enforcement removal procedure](#removal-and-rollback).

The [reboot test](../deployments/systemd/tests/verify-reboot.sh) uses a
disposable systemd VM with SSH, passwordless `sudo`, and `ip` and `unshare`
installed. On that VM, put the exact line `ztap test VM` in
`/etc/ztap-disposable-reboot-test`. The test installs runtime-service
fixtures under the production unit names. It checks three new Linux boot
IDs, first-packet isolation in both cgroup layouts, and host-network traffic.
It verifies that an unsupported kubelet root and a partially published
ownership journal each block both startup jobs. It then cleans up the pins
and verifies protection on the same boot. Build both binaries for the guest
architecture.

```sh
build_dir=$(mktemp -d)
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "$build_dir/ztap" ./cmd/ztap
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -tags=integration -c -o "$build_dir/enforcer.test" ./internal/enforcer
deployments/systemd/tests/verify-reboot.sh REBOOT_TEST_VM "$build_dir/ztap" "$build_dir/enforcer.test"
```

### Measured fail-open intervals

The [historical reference evidence](performance.md#historical-reference-results)
on Linux `6.17.0-1022-azure` recorded these separate boundaries for the
250-Pod/25-policy/2,500-rule fixture. These describe the older process-owned
implementation and remain historical measurements:

| Boundary | Measurement | What was observed |
| --- | ---: | --- |
| Pod start to classification | 103.284 ms p95 | Newly Running Pod appeared in a synchronized fake informer cache with its cgroup already present; API-server and runtime startup are excluded. |
| Orderly agent shutdown through replacement apply | 314.103 ms p95 | Process-owned links closed, then a new native agent applied the fixture. |
| SIGKILL to first allowed packet | 3.453 ms p95 | A link-owning child process was killed; this measures when fail-open begins, not when Kubernetes recovers. |
| Planned DaemonSet replacement | 1,652 ms | In kind, the selected smoke client first became allowed and was then blocked again on the same node. The replacement Pod was observed Running inside the interval and confirmed Ready. |

The failed-update Linux test separately preserved the active policy on an
already classified cgroup after an injected candidate-link failure. A newly
created cgroup had no link and sent an allowed packet until a controlled
retry classified it. The first allowed probe to the blocked probe after retry
spanned 2,056.943 ms in that test. This is a probe-to-retry measurement, not a
bound on Kubernetes watcher delay or failure recovery. A selected container
could also send before its ID and cgroup became visible to the watcher. The
current inherited guard blocks that unclassified interval after installation.

## Agent flags

The `--run-dir` directory and its ancestors must be owned by root or the
effective user and must forbid group and other writes. A sticky ancestor
such as `/tmp` is allowed when the final directory is protected. Lock files
must be owned by the effective user, have owner-only permissions (normally
`0600`), and have no hard links. The agent and flow reader reject unsafe
existing paths without changing their ownership or permissions.

The DaemonSet starts the equivalent of:

```sh
ztap agent \
  --node-name="$NODE_NAME" \
  --cgroup-root=/host/sys/fs/cgroup \
  --bpffs-root=/host/sys/fs/bpf \
  --run-dir=/run/ztap \
  --listen=:9090
```

| Flag | Default | Purpose |
| --- | --- | --- |
| `--node-name` | Required | Exact Kubernetes node name; supplied by the Downward API in the manifest |
| `--kubeconfig` | Empty | Uses in-cluster credentials by default. A file path selects credentials and cluster for Kubernetes API access. |
| `--cgroup-root` | `/sys/fs/cgroup` | Cgroup v2 root; manifest overrides it to `/host/sys/fs/cgroup` |
| `--bpffs-root` | `/sys/fs/bpf` | Mounted bpffs root; manifest overrides it to `/host/sys/fs/bpf` |
| `--run-dir` | `/run/ztap` | Shared node-agent and flow-reader lock directory |
| `--listen` | `:9090` | Health, readiness, and metrics listener |
| `--dry-run` | `false` | Compiles snapshots without loading or attaching eBPF; never reports enforcement readiness |

Run enforcement in the agent DaemonSet. At startup the agent reads the
initializer's bootstrap record and verifies its own process against the
container cgroup for its Downward API `POD_UID`. For development from a
Linux node shell, use `--dry-run` with a kubeconfig for the target cluster
and that node's Kubernetes name. A dry run still takes the agent lock and
opens the status listener. Give it a separate protected `--run-dir` and
an unused `--listen` address if the DaemonSet is running there.

The status listener has no authentication. Restrict access through the cluster
network configuration or choose a narrower listen address for development.
Run `ztap agent --help` for the current flags; global logging flags apply too.

## Health and metrics

- `GET /healthz` reports process health.
- `GET /readyz` reports active enforcement readiness.
- `GET /metrics` exposes Prometheus text metrics.

These endpoints accept `GET` only; other methods receive `405 Method Not
Allowed`. During graceful shutdown, `/readyz` changes to HTTP 503 with reason
`stopping` before the status listener closes.

The manifest annotates the Pod for a Prometheus-compatible scraper. Port
forward the agent Pod when diagnosing a local installation. Set `POD` to
an agent name from `kubectl --context YOUR_CONTEXT -n ztap-system get pods -o wide`:

```sh
kubectl --context YOUR_CONTEXT -n ztap-system port-forward "pod/$POD" 9090:9090
```

Keep port forwarding running, and use a second terminal:

```sh
curl http://127.0.0.1:9090/healthz
curl http://127.0.0.1:9090/readyz
curl http://127.0.0.1:9090/metrics
```

Readiness is false during initial cache synchronization, dry-run, an apply
failure, uncertain committed identity, or local quarantine. Controller readiness
does not determine the lifetime of pinned enforcement. Unknown containers
remain blocked while classification is pending. While running containers have
unresolved cgroups, the agent retries reconciliation with exponential backoff
from one second to one minute, even on a quiet cluster. Apply failures have
their own backoff starting at one second. Existing containers
retain the committed policy when the controller is unavailable.

| `/readyz` reason | HTTP status | Meaning |
| --- | --- | --- |
| `starting` | 503 | Initial synchronization or first apply has not completed |
| `dry_run` | 503 | Compilation succeeded without changing kernel state |
| `quarantined` | 503 | At least one local subject has a quarantined direction |
| `apply_error` | 503 | The agent could not validate or publish the proposal. Previously committed enforcement remains active. |
| `status_error` | 503 | The policy is active, but the agent could not publish its enforcing lifecycle status. |
| `stopping` | 503 | Graceful shutdown has begun |
| `ok` | 200 | A snapshot is applied with no local quarantine |

Useful metrics include `ztap_agent_ready`, `ztap_agent_enforcing`,
`ztap_enforced_cgroups`, `ztap_compiled_rules`, `ztap_quarantined_cgroups`,
`ztap_unresolved_running_containers`, and `ztap_active_policy_epoch`.
`ztap_pod_start_classification_delay_seconds` measures time from the resolver's
first observation of a running container through the controller's post-apply
classification update. Synchronous cleanup can extend the measured interval
past the kernel policy switch. Cgroups already classified
when the agent restarts contribute no new sample.
`ztap_active_enforcement_generation{generation="..."}` identifies the compatible
program generation, and
`ztap_last_successful_reconciliation_timestamp_seconds` reports this controller's
last successful apply separately from the recovered policy epoch.
`ztap_policy_reconciliations_total` counts attempts with a `result` label of
`success`, `rejected`, or `error`. `ztap_policy_reconcile_duration_seconds`
includes snapshot construction, resolution, compilation and application.
It excludes API list latency and debounce.

For live reconciliations, `ztap_policy_reconciliation_dispositions_total`
counts kernel outcomes separately. The `disposition` label and log field
use `committed` for a new epoch, `unchanged` for an accepted match, and
`not_committed` for an unsuccessful proposal. Dry runs skip this counter.
When a lifecycle write fails, the attempt counts as an error even though
the policy gauges and classification timing reflect the active candidate.
The last successful reconciliation timestamp stays unchanged.

`ztap_policy_cleanup_pending` is 1 while a retired slot or obsolete link
needs cleanup. This includes cleanup after recovery or a failed proposal.
The engine retries before accepting the next snapshot. Deferred cleanup
alone leaves a successful commit and its readiness intact.

## Live flow diagnostics

Select the agent Pod on the workload's node using `get pods -o wide`, set
`POD` to its name, and invoke the binary directly inside the scratch image:

```sh
kubectl --context YOUR_CONTEXT -n ztap-system exec -i "$POD" -- \
  /ztap flows --bpffs-root=/host/sys/fs/bpf --output json
kubectl --context YOUR_CONTEXT -n ztap-system exec -i "$POD" -- \
  /ztap flows --bpffs-root=/host/sys/fs/bpf --action blocked --direction egress
```

On the Linux node itself, use `ztap flows` with its default `/sys/fs/bpf` root
and `/run/ztap` directory. With export disabled, one CLI session per node
can read the pinned maps directly. Give it permission to read the maps and
the same bpffs and run-directory locations as the agent. With export enabled,
the agent reads the ring and serves up to 16 root-only CLI subscriptions on
`flows.sock` inside the shared run directory. Its absolute socket path must
fit within Linux's 107-byte limit. Each subscription applies its own filters.
Cancel with Ctrl-C to end the command successfully. Agent shutdown, a stale
heartbeat, or an agent restart closes the connection and the CLI reports the
interruption.

`--output` accepts `table` (default) or `json`. Filters accept `--action`
(`allowed`, `blocked`), `--protocol` (`TCP`, `UDP`), and `--direction`
(`ingress`, `egress`). JSON output is one object per line, with `timestamp`,
`policy_epoch`, `cgroup_id`, `direction`, `protocol`, `src_ip`, `src_port`,
`dst_ip`, `dst_port`, `action`, `reason`, and `schema_version` (currently `1`).

Flow events are rate-limited and can be dropped when the ring buffer is full.
Inspect `ztap_packet_decisions_total` (labels `action`, `direction`, `reason`)
and `ztap_flow_events_dropped_total` (`reason` is `rate_limited` or `ring_full`)
for packet decisions and suppressed events. An empty stream alone does not prove that
no packets were allowed or blocked; event loss does not change enforcement.

### Cluster-wide OpenTelemetry logs

Set `--otlp-flow-logs` on each node agent to send `ztap.policy.decision` logs
over OTLP/HTTP with protobuf. Use the
[Collector and Loki example](../examples/otel-flow-logs/) to try central queries
with the shipped DaemonSet and mutual TLS.

| Setting | Value |
| --- | --- |
| `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` | Full logs URL such as `https://collector.example:4318/v1/logs`. `OTEL_EXPORTER_OTLP_ENDPOINT` is the base URL fallback and receives the `/v1/logs` suffix. The local default is `http://localhost:4318/v1/logs`. |
| `OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE` | Optional PEM CA file for the receiver. System roots apply by default. |
| `OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE`, `OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY` | PEM client credentials for mTLS. Mount both through a Secret. |
| `OTEL_EXPORTER_OTLP_LOGS_HEADERS`, `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT` | Optional comma-separated `key=value` headers and per-attempt timeout in milliseconds. Default timeout is 3,000 ms. |
| `ZTAP_CLUSTER_NAME` | Optional cluster name. Set it consistently on every agent if the backend aggregates multiple clusters. |
| `--otlp-flow-queue-capacity` | Waiting records per node, default 2,048. Up to 256 records can be in the worker's batch, which flushes after at most one second when the worker is idle. |
| `--otlp-flow-exclude-namespace` | Optional comma-separated subject namespaces to omit from export. When set, the agent also omits records whose subject namespace it cannot verify, including buffered records from before recovery. Use this for an isolated in-cluster telemetry receiver to prevent its traffic from feeding back into the export stream. |

OTLP client settings use their unsuffixed signal fallback such as
`OTEL_EXPORTER_OTLP_CERTIFICATE` when the logs-specific value is empty. The
total retry budget is 15 seconds per batch. Graceful agent shutdown gives the
worker up to 5 seconds to flush. A receiver's `Retry-After` also pauses later
batches until that interval expires. Retries following a lost acknowledgement
may deliver duplicates.

The log resource identifies the agent, node, and configured cluster. Each log
includes the kernel decision time and the agent observation time. Attributes
include the action, direction, reason, packet tuple when parsed, local policy
epoch, cgroup ID, and raw event schema version. Policy epoch and cgroup ID are
decimal strings for full unsigned 64-bit precision. A resolved subject has Pod
UID, namespace, and name under `ztap.subject.k8s.*`. The subject is the workload
whose cgroup made the decision, including the receiving Pod on ingress. The
agent retains identities for eight recent committed epochs. Within each epoch,
it keeps the two latest identities for each cgroup and uses kernel decision
time to attribute buffered records across a mirror Pod recreation. A record with
no verified subject identity keeps the raw cgroup ID when namespace exclusions
are disabled. The `rule` reason identifies a compiled allow match.
Kernel packet counters cover packet decisions before event rate limiting.
The ancestor workload guard reports blocks through its own counters outside
this event path.

Use the agent's existing `/metrics` endpoint to distinguish loss stages.

| Metric | Interpretation |
| --- | --- |
| `ztap_flow_reader_active`, `ztap_flow_reader_lock_busy`, `ztap_flow_export_config_valid` | A direct reader can hold the lock until its CLI session ends. The agent waits in the background. An invalid exporter configuration appears in the agent log. |
| `ztap_flow_userspace_dropped_total` | Decode errors, reader or export channel saturation, queue saturation, and shutdown discards. `cli_slow` counts loss on local CLI subscriptions independently. |
| `ztap_flow_export_queue_depth`, `ztap_flow_export_queue_capacity`, `ztap_flow_export_queue_high_water` | Current waiting records, configured capacity, and peak observed queue depth since startup. |
| `ztap_flow_export_records_total` | Receiver-acknowledged, confirmed rejected, exhausted retry, and unknown-delivery records. Acknowledgement covers the immediate receiver. |
| `ztap_flow_export_retries_total`, `ztap_flow_export_last_ack_timestamp_seconds` | Retry attempts and the most recent acknowledgement that accepted at least one record. |
| `ztap_flow_export_filtered_total` | Records deliberately omitted from export by the subject namespace filter. |

## Migration warning

The new agent reads native `NetworkPolicy` objects. It can report Ready
after applying an empty snapshot, which leaves ordinary workloads unisolated.

1. Export the old `ZtapNetworkPolicy` objects while the CRD still exists.
   Translate them into native policies and run `ztap validate --file` on
   each file. Deleting the CRD also deletes its stored objects.
2. Drain the affected workloads or gate their traffic independently of ZTAP
   before stopping the old operator and agent. Keep that protection in place
   throughout the cutover.
3. Apply the translated policies with `kubectl --context YOUR_CONTEXT apply -f <policy-file>`.
   Install both DaemonSets and verify rollout and agent readiness on every
   affected node using the [install procedure](#install).
4. From representative Pods selected by the translated policies, verify an
   expected allow and an expected deny for each affected traffic direction.
   Keep ordinary workload traffic gated until these checks pass, then restore it.

## Troubleshooting

- `unsupported cgroup layout`: verify cgroup v2 and containerd's systemd
  cgroup driver; the agent intentionally does not guess paths.
- `readyz` returns 503 with a quarantine reason: inspect agent logs and correct
  or delete the rejected policy selected on that node.
- Missing eBPF attach or bpffs errors: verify the host mount, kernel feature
  probes, and the four capabilities in the manifest. Do not enable privileged
  mode as a workaround.
- `ImagePullBackOff`: check that the image is reachable by every node and
  that the source manifest's local placeholder has been replaced.
- For `apply_error` or unresolved containers, inspect logs and
  `ztap_unresolved_running_containers`. Verify the containerd identity and
  cgroup path. The previous policy remains active.
- For `status_error`, inspect the lifecycle write error and the logged
  `disposition`, `policy_epoch` and `cleanup_pending`. An identical retry
  republishes status without advancing the epoch. A startup failure can
  restart the agent while the pinned policy continues enforcing.
- Agent or reader lock already held: stop the other process using that
  node's run directory. Locks are released automatically after a crash;
  deleting a live lock file can allow competing owners.

## Removal and rollback

Only roll back to a persistence-aware image with compatible ABI and packet
semantics. The historical process-owned image is not a supported live rollback.
Drain or gate traffic before an incompatible migration.

Before rolling back to an image that predates a port feature in use, replace
the affected policies while the newer agent is running. For numeric ranges,
verify that every affected node has reconciled and retired the old slot.
Older images refuse to recover pinned slots containing range entries and
leave the existing enforcement in place.

For an image rollback, apply the saved manifest containing the previous
digest for both the bootstrap initializer and the agent. Use the path to
your saved manifest in the first command.

```sh
kubectl --context YOUR_CONTEXT apply -f ztap-agent.previous.yaml
kubectl --context YOUR_CONTEXT -n ztap-system rollout status daemonset/ztap-node-init --timeout=5m
kubectl --context YOUR_CONTEXT -n ztap-system rollout status daemonset/ztap-agent --timeout=5m
```

If the last rollout changed only agent flags, restore the preceding agent
revision and check its rollout.

```sh
kubectl --context YOUR_CONTEXT -n ztap-system rollout undo daemonset/ztap-agent
kubectl --context YOUR_CONTEXT -n ztap-system rollout status daemonset/ztap-agent --timeout=5m
```

### Full uninstall

On each node using the [systemd reboot guard](#reboot-protection-on-systemd-nodes),
drain the node before removing the guard dependencies. Otherwise the next
boot reinstalls the guard after its agent is gone, leaving ordinary Pods
blocked. For the supplied units, remove the two ZTAP drop-ins and the guard
service, then reload systemd. Use the actual unit names if you customized
the installation.

```sh
sudo rm -f /etc/systemd/system/containerd.service.d/50-ztap-boot-guard.conf \
  /etc/systemd/system/kubelet.service.d/50-ztap-boot-guard.conf \
  /etc/systemd/system/ztap-boot-guard.service
sudo systemctl daemon-reload
systemctl cat containerd.service kubelet.service
```

Check that neither effective runtime unit still requires or invokes the
guard. Preserve site-managed slice and kubelet settings, and keep the
matching ZTAP binary available for cleanup. The pinned guard continues
enforcing during the current boot.

Delete both DaemonSets and wait for their Pods to exit.

```sh
kubectl --context YOUR_CONTEXT -n ztap-system delete daemonset ztap-agent ztap-node-init --cascade=foreground --timeout=5m
```

Then run the matching Linux binary with administrator privileges on **each**
node, using that node's actual bpffs and runtime directory:

```sh
sudo /path/to/ztap cleanup --bpffs-root=/sys/fs/bpf --run-dir=/run/ztap
```

Cleanup acquires the agent lock, refuses a competing agent, verifies ownership
before mutation, preserves unrelated objects, and supports retry after partial
removal. Run it before deleting the deployment's RBAC and admission resources.
After cleanup succeeds on every node, delete the remaining objects using
the manifest you installed. This deletes `ztap-system` and all resources in
that namespace. For a registry-backed installation, substitute the path to
your digest-pinned manifest.

```sh
kubectl --context YOUR_CONTEXT delete --ignore-not-found -f deployments/kubernetes/ztap-agent.yaml
```

The `NetworkPolicy` objects in other namespaces remain stored. After node
cleanup, ZTAP no longer enforces them. Return drained nodes to service when
they are ready for the intended post-uninstall network policy.
