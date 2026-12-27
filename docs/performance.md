# Performance evidence

ZTAP's performance claims refer to a specific source commit, fixture, and Linux
environment. Offline validation and Go-only benchmarks do not establish
kernel-path performance or Kubernetes availability.

- [Historical reference results](#historical-reference-results)
- [Restart continuity results](#restart-continuity-results)
- [OpenTelemetry decision logs](#opentelemetry-decision-logs)
- [Local startup and reconciliation comparison](#local-startup-and-reconciliation-comparison)
- [Run measurements](#run-measurements)
- [Evidence contract](#evidence-contract)
- [CI acceptance](#ci-acceptance)

## Historical reference results

The measurements below were recorded on September 24, 2026, at source commit
`1b196c068b9ea42d545303dc56c77c1c5dc1ff44`.
[Measurement run 36055138894](https://github.com/saadshabir/ZTAP/actions/runs/36055138894)
produced fresh measurements and combined them with the privileged eBPF and
capability-only Kubernetes evidence from the successful same-commit
[Migration CI run 36052715910](https://github.com/saadshabir/ZTAP/actions/runs/36052715910).

The reference fixture contains 250 Pods, 25 policies, and 2,500 compiled
ordinary rules. The Linux/amd64 runner used Go `1.26.6` and kernel
`6.17.0-1022-azure`; the measurement process was pinned to CPUs `0,1` with
`GOMAXPROCS=2`. The host exposed four CPUs and no finite quota in its readable
`cpu.max` entries. The separate kind reference node had a two-CPU cgroup
quota and Kubernetes `1.36.4`, with kindnet's policy controller disabled.

| Measurement | Result | Scope |
| --- | ---: | --- |
| Warm engine update p95 | 45.171 ms | Same policy reapplied to attached cgroups after two warm-ups. That engine still repopulated and flipped slots |
| Native reconciliation p95 | 146.319 ms | Synchronized fake informer cache and real engine apply; excludes API list latency and fixed debounce |
| Initial activation p95 | 417.027 ms | Fake-client startup through observed activation and shutdown, including metrics polling |
| Policy update to observed epoch p95 | 103.956 ms | Fake-client update, debounce, compilation, apply and metrics polling |
| New Pod classification p95 | 103.284 ms | Newly Running Pod in a fake cache with its cgroup already created; excludes API-server and runtime startup |
| Orderly restart p95 | 314.103 ms | Process-owned engine shutdown, replacement startup, and initial apply |
| SIGKILL to first allowed packet p95 | 3.453 ms | Link-owning child process and one selected cgroup; measures onset of fail-open, not recovery |
| Same-node DaemonSet rollout fail-open interval | 1,652 ms | Capability-only agent in kind, from first allowed probe to restored deny |
| Quiet shipped-agent maximum | 0.000683 CPU cores; 49.379 MiB `memory.current` | Three five-second kind samples; cgroup memory includes non-RSS charges |
| Quiet helper maximum | 0 measured CPU cores; 55.605 MiB RSS | Three five-second fake-client samples; CPU is limited by process-tick resolution and kernel-map memory is excluded |
| UDP p99 latency increase | 0.996 µs | Three loopback samples, 10,000 round trips each, from one selected cgroup |
| Maximum sampled TCP throughput regression | 4.113% | Three detached/attached comparisons, each transferring 8 GiB |
| Flow decisions | 60,099 accounted | 12,000 delivered + 48,099 rate-limited + 0 ring-full over 60.100 seconds |

The failed-update integration test retained policy on an already classified
cgroup while a newly created cgroup remained unobserved. Its first allowed
probe through a controlled retry and subsequent blocked probe spanned
2,056.943 ms. That is a probe-to-retry measurement, not a bound on watcher
delay or failure recovery.

Results are rounded from the historical measurement data. They describe that
source commit and those fixtures; later dependency updates, other nodes, and
workloads require fresh measurements.
Pod-start, restart, crash, and rollout measurements have different boundaries;
none is a zero-gap availability guarantee. See
[deployment limits](deployment.md#upgrade) for their operational meaning.

## Restart continuity results

The October 9, 2026 working-tree implementation was tested on arm64 Linux
`7.0.14-orbstack-00380-ga7e0a2dc9535`, containerd `2.3.4`, Kubernetes `1.36.4`,
and Go `1.26.9`. The capability-only agent retained enforcement through a
3-second pause, a kill with replacement delayed under the node lock, compatible
image replacement, and rollback. Across the 52.232-second observation interval,
the directional TCP probes recorded **zero prohibited connections**, with
5,423 allowed ingress responses and 5,424 allowed egress responses. The images
shared durable ABI 3 and packet semantics 2; Linux tests separately changed
actual BPF tags and crashed between directional updates.

New selected Pods were created during agent pause, termination, kill, and API
disconnection. Each had a sustained pre-recovery observation of at least
3.065 seconds, zero premature TCP connections, and zero prohibited connections
in both directions. After classification, allowed controls and unisolated Pods
worked. New host-network sockets, accepted TCP sockets, and node/self exceptions
also passed. The evidence binds full Pod/container identities to actual cgroup
IDs and directional kernel counters at the protected policy epoch.

The privileged race-enabled Linux suite covers 17 existing-subject outage and
transaction/upgrade cases, plus crashes after all three parent-guard program
updates, both supported systemd layouts, incomplete committed identities,
capacity/partial-pin failures, cgroup replacement, partial cleanup, duplicate
locks, and flow-reader recovery. Explicit deployed uninstall retained protection
after DaemonSet deletion and removed it only through the locked cleanup command.

These are finite observations of these source images and failure schedules.
They establish neither reboot continuity nor a universal absence of failure
windows. The historical latency, throughput, and resource figures above remain
unchanged; the full hosted performance fixture was not rerun for this local
record. The [result summary and raw transcripts](evidence/restart-continuity-2026-10-09/results.json)
retain durations, counts, identities, kernel/runtime versions, and image identity.
Revalidate the recorded restart bundle with:

```sh
go run ./tools/phase5verify -restart-dir=docs/evidence/restart-continuity-2026-10-09
```

## OpenTelemetry decision logs

On November 26, 2026, the two-node kind fixture ran on arm64 Linux
`7.2.12-orbstack-00394-gbecdd6130068`, containerd `2.3.4`, Kubernetes
`1.36.4`, and Go `1.27.4`. Both kind nodes shared the same Linux VM.
Each row records a three-second TCP transfer and 1,500 UDP round trips between
the same Pods. CPU and RSS describe the client node's agent process. Policy
convergence includes the API update, reconciliation, and metrics polling.
The enabled scenarios used a 64-record queue to exercise saturation.

| Export | TCP GiB/s | UDP p99 (µs) | Agent CPU cores | Agent RSS (MiB) | Queue high-water | API update to epoch (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Disabled | 8.94 | 18.04 | 0.0032 | 20.4 | — | 304 |
| Healthy | 9.21 | 18.54 | 0.0097 | 43.2 | 64 | 306 |
| Collector offline | 9.31 | 40.34 | 0.0065 | 41.6 | 64 | 298 |

The client agent counted 2,915 additional queue drops while the Collector was
offline. Both agents stayed Ready, and the node-local CLI showed the new
egress deny. Loki returned a fresh deny after recovery with the same agent
instances. The selected decision-to-query samples were 1.27 and 1.33 seconds
for allowed egress and ingress, 1.42 seconds for egress revocation, 20.39
seconds for ingress revocation, and 8.79 seconds for the post-recovery deny.
These samples characterize this run, including buffering and query polling.
[Decision and performance evidence](evidence/otel-flow-logs-2026-11-26/) ·
[Reproduction steps](development.md#test-layers)

The separate Linux Phase 5 gates passed on a repeat run with CPUs 0 and 1
after the kind cluster was shut down. The detached-versus-attached packet
gate measured a maximum TCP regression of 7.06% against its 10% threshold.
The first run measured 14.57%, and the base revision measured 2.36% in the
same two-CPU environment after the kind shutdown. The repeat reconciler,
resource, and continuity checks passed, and all 60,095 flow decisions were
accounted for. `make verify-performance` validated the repeat bundle.
[First packet run](evidence/otel-flow-logs-2026-11-26/phase5-packet-first.json) ·
[Base revision](evidence/otel-flow-logs-2026-11-26/phase5-packet-base.json) ·
[Repeat packet run](evidence/otel-flow-logs-2026-11-26/phase5-packet-repeat.json)

## Local startup and reconciliation comparison

The December 1, 2026 samples compare `949f325` with the working tree before
the namespace-scoped Pod label index. Both versions ran the same workloads on
arm64 Linux with Go 1.27.4, CPUs 0 and 1, and `GOMAXPROCS=2`. The Go
benchmark rows show the median of five runs. The full-agent rows show the
median of six samples across two runs per revision.
[Samples and environment](evidence/performance-2026-12-01/measurements.txt)

| Workload | Before | After | Speedup |
| --- | ---: | ---: | ---: |
| Four informers from start to synchronization, fake API with one Node and one Namespace | 101.84 ms | 0.423 ms | 241× |
| Load and validate the default-deny example in memory | 12.39 µs | 10.69 µs | 1.16× |
| Compile 250 Pods, 25 policies, 2,500 rules | 717 µs | 341 µs | 2.10× |
| Encode 2,500 compiled rules for the engine | 415 µs | 50.5 µs | 8.21× |
| Reconcile snapshot with a no-op engine, policy change | 1.377 ms | 1.086 ms | 1.27× |
| Reconcile snapshot with a no-op engine, Pod IP change | 1.307 ms | 1.027 ms | 1.27× |
| Reconcile snapshot with a no-op engine, label selectors | 2.702 ms | 1.703 ms | 1.59× |
| Agent startup through observed activation and shutdown, fake API and real kernel enforcement | 212.27 ms | 109.39 ms | 1.94× |
| Fake-client update to observed active epoch, same agent fixture | 104.06 ms | 103.65 ms | 1.00× |

The activation timer includes fake-client setup, informer synchronization,
cgroup resolution, compilation, kernel apply, observation and agent shutdown.
The event timer starts before the fake API update and stops when metrics
show the next active epoch, before shutdown. It includes the 50 ms debounce.
Both probes sleep 100 ms between metrics checks. A result near 104 ms can
reflect the first poll after an update. Neither probe measures cluster
propagation or exercises the deployed inherited guard.

The compiler used 470,597 bytes per operation, down from 735,545, while
allocations increased from
3,826 to 3,892. The engine encoder went from 62 allocations to 11.

In the separate three-sample real-kernel gate, changed-policy apply p95 fell
from 6.26 ms to 4.87 ms. Both revisions passed the UDP, TCP and flow-accounting
gates. The CI compatibility-image step took 2.46 s with the source build and
0.39 s when derived from the existing local agent image. That comparison
covers the second image in the rollout test with a warm builder.

To compare the current tree with `949f325` on Linux, start in the current
repository root. The baseline patch adds the three missing benchmarks and
calls the original informer registration and cache-sync functions. Both
informer runs use the same fake objects and timer boundaries.
[Baseline benchmark patch](evidence/performance-2026-12-01/baseline-benchmarks.patch)

```sh
set -eu
candidate=$(pwd)
baseline=$(mktemp -d)
git archive 949f325f891051bf1f2a2c0b382cdf697d27012a | tar -x -C "$baseline"
(cd "$baseline" && git apply "$candidate/docs/evidence/performance-2026-12-01/baseline-benchmarks.patch")
for tree in "$baseline" "$candidate"; do
  agent=./internal/agent
  [ -d "$tree/internal/agent" ] || agent=./internal/cli
  (cd "$tree" && GOMAXPROCS=2 taskset -c 0,1 go test -p=1 -run '^$' -benchmem -benchtime=350ms -count=5 \
    -bench '^Benchmark(NativeInformerStartup|LoadExample|CompileReferenceFixture|EncodeReference|NativeSnapshotReconciliation)$' \
    ./internal/policy ./internal/enforcer "$agent")
done
```

## Run measurements

### Compiler benchmark

```sh
GOCACHE="$PWD/.cache/go-build" GOFLAGS=-buildvcs=false \
  go test -run '^$' -bench '^BenchmarkCompileReferenceFixture$' -benchmem -count=5 ./internal/policy
```

This measures compilation for the reference fixture only. It cannot satisfy
packet-path, resource, flow-accounting, or fail-open gates.

For before-and-after comparisons, use the same Go toolchain, host, and
`GOMAXPROCS` setting for both revisions. Run the benchmarks sequentially on
an idle host; concurrent builds and analysis can distort timings. Compare
the median `ns/op` across runs alongside `B/op` and `allocs/op`, and record
both source revisions and the environment. Local compiler improvements do
not update the historical reference measurements above; those require fresh
Linux evidence for the changed commit.

### Peer expansion benchmark

```sh
GOMAXPROCS=2 GOFLAGS='-p=1 -buildvcs=false' \
  go test ./internal/policy -run '^$' \
  -bench '^BenchmarkCompilePeerExpansion$/^named-cidr(-overlap)?$' \
  -benchmem -count=5
```

Each synthetic workload compiles 100 policies against 5,000 remote Pods
in 200 namespaces and produces 2,500 rules. The overlap case includes nested
blocks, exceptions, explicit restoration of an excluded address, and TCP and
UDP named ports. This measures compiler work only. Use the identical
`peer_benchmark_test.go` on both revisions, copying it into a disposable
baseline checkout if needed. Record individual timings and allocations,
toolchain, host and revisions separately from the reference fixture.

### Local compiler comparison (October 8, 2026)

On an Apple M4 running macOS `27.0.1`, Go `1.27.1` (`darwin/arm64`), and
`GOMAXPROCS=2`, the reference compiler fixture was measured before and after
the compact IPv4 rule keys, typed rule sorting, Pod references, read-only
label reuse, and exclusion-free CIDR fast path. The baseline was commit
`210e0e68b41e9c7d2d37e8ffb8d1352cf2bfe9ea`.

Both versions were compiled into test binaries and run sequentially with
`-test.run '^$' -test.bench '^BenchmarkCompileReferenceFixture$' -test.benchmem
-test.count=5`. The table reports the median of each metric across five runs:

| Compiler metric | Before | After | Reduction |
| --- | ---: | ---: | ---: |
| Time per compile | 976,952 ns | 706,583 ns | 27.7% |
| Allocated bytes per compile | 1,185,521 B | 726,073 B | 38.8% |
| Allocations per compile | 5,330 | 3,826 | 28.2% |

The fixture remains 250 Pods, 25 policies, and 2,500 ordinary rules. This
comparison measures the Go compiler only; Linux reconciliation, packet,
resource, and availability results require a fresh Linux measurement run.

### Reconciliation and build comparison

The Linux snapshot benchmark keeps 250 local Pods, 25 policies, and 2,500
compiled rules in each scenario: unchanged snapshots, changing policies, Pod
IP churn, and namespace/Pod selectors with match expressions. Pods also carry
unconsumed annotations and environment variables to exercise object-copy cost.
It measures cache reads, filesystem identity checks and compilation with a
no-op engine; it excludes kernel map writes, watch delivery and debounce.

```sh
GOMAXPROCS=2 go test ./internal/agent -run '^$' \
  -bench '^BenchmarkNativeSnapshotReconciliation$' -benchmem -count=5
```

On a disposable privileged Linux host, with bpffs mounted, collect cold build
samples, package/module graphs, binary size, the snapshot benchmarks, and the
existing real-engine reconciliation, event and quiet-helper RSS measurements:

```sh
sudo --preserve-env=PATH,GOCACHE,GOMODCACHE,GOFLAGS \
  bash tools/measure-reconciliation.sh .cache/reconciliation-before
```

Repeat into a new `reconciliation-after` directory at the same Go version,
CPU affinity, `GOMAXPROCS`, architecture and environment, sequentially after
other builds/tests finish. The script records source changes and added files,
uses a private empty build cache for each cold sample, and retains raw outputs.
Copy the same benchmark file into the baseline checkout before building its
test binary. Install `/usr/bin/time` for build measurements. Set
`ZTAP_MEASUREMENT_IMAGE` to a freshly built image tag to record its identity
and size; retain the Docker build log separately because Docker's layer cache
makes its build duration different from the cold Go build measurement.

The [October 10 local comparison](evidence/reconciliation-2026-10-10/README.md)
retains matched before/after measurements and validation transcripts.

The real-engine outputs use the existing fake Kubernetes client and exact
containerd cgroup fixture. The resource output is helper RSS, excluding kernel
maps, rather than the shipped DaemonSet's cgroup memory. Reconciliation/event
p95 is the maximum of three retained samples. This comparison bundle is
separate from the complete hosted acceptance evidence and does not update
historical packet, resource, or availability claims.

### Changed-policy engine apply

On November 16, 2026, a local Linux arm64 comparison ran on OrbStack kernel
`7.2.12-orbstack-00394-gbecdd6130068` with Go 1.27.4, CPUs `0,1` and
`GOMAXPROCS=2`. Each variant ran six groups of 120 applies after warming both
slots. The fixture alternated one rule port and checked that each apply
advanced the epoch and left no deferred cleanup. Its 250 subjects already had
links and explicit workload classification.

The baseline CPU profile attributed 49% of samples to slot cleanup and 44%
to map iteration, which overlapped. Snapshot encoding across both passes
accounted for 23% of sampled allocation bytes. The table reports the median
of the six per-run medians and p95s, plus median allocated bytes per apply.

| Variant, 2,500 rules | Median | p95 | Bytes per apply |
| --- | ---: | ---: | ---: |
| Baseline (`ea2aae9`) | 12.76 ms | 14.30 ms | 2,468,010 |
| Reuse the normalized snapshot | 12.25 ms | 13.39 ms | 1,982,918 |
| Reuse plus batched LPM writes and deletes | 11.10 ms | 12.65 ms | 1,930,026 |
| Reuse plus batched LPM writes, scans and deletes | 8.03 ms | 8.87 ms | 1,944,206 |

The 10-rule, one-subject fixture stayed near 0.22 ms median. The comparison
measures repeated engine applies with real cgroups and maps. Informer
delivery, debounce, snapshot compilation and new link attachment are outside
the timed path.

The fake-client agent event harness recorded 24 samples per revision.
Median event-to-observed-epoch time was 104.87 ms at baseline and 104.26 ms
with batching and snapshot reuse. The harness polls metrics every 100 ms
and includes the 50 ms debounce, so these samples do not resolve a material
event-latency improvement.

### Linux performance harness

The [direct apply test](../internal/enforcer/engine_linux_performance_test.go)
creates cgroups and the engine before timing, then applies twice to warm
both slots. Each timed call alternates one rule port and reuses the subject
links. It includes map updates, publication and synchronous retirement work.
It excludes initial attachment, compilation and the identical-snapshot path.

The [agent tests](../internal/agent/agent_performance_test.go) use the
activation and event boundaries described above. Pod-start timing runs from
fake Pod creation with a pre-existing cgroup to observed classification
and active metrics. Reconciliation alone uses the agent's first duration
histogram sample, excluding the external poll, startup and shutdown. Pinned
state can survive agent shutdown between samples. These fixtures omit the
inherited guard. Use the separate guard tests for continuity evidence.

The guarded comparison uses the same 250 subjects and 2,500 rules under
one synthetic workload parent. Each of three pairs starts with a fresh pin
directory. Both timers start before opening the persistent engine and end
when apply returns. Cold installation includes guard and subject attachment
and the first commit. Recovery reopens the same pins and requires an unchanged
result at the original epoch. The separate `guarded_identical_apply_ms` timer
covers a second apply on the open engine before close. Fixture creation, identity collection, engine
close, API synchronization and process startup are outside both timers.
These samples have no latency gate. They do not measure a cluster outage.

Use a disposable Linux host with cgroup v2, mounted bpffs, and the privileges
required by [the integration suite](development.md#test-layers). Pin the
measurement process to CPUs `0,1`, as the hosted performance job does:

```sh
sudo --preserve-env=PATH,GOFLAGS,GOMODCACHE,GOCACHE \
  taskset --cpu-list 0,1 make performance
make verify-performance PHASE5_EVIDENCE_DIR=dist PHASE5_REQUIRE_CURRENT=1 \
  PHASE5_EXPECTED_COMMIT="$(git rev-parse HEAD)"
```

The target sets `GOMAXPROCS=2`, assigns one run ID to both test processes,
and removes only its ten named JSON outputs before generating fresh evidence.
It rejects a symlinked or non-directory `dist` root. The harness uses real
cgroups and packets, while native-agent tests use a fake Kubernetes client.

Local `make performance` does not produce the hosted kind resource, status,
flow, or rollout transcripts. Verifying local JSON alone therefore does not
establish the full Linux/Kubernetes acceptance contract. If privileged execution
leaves files owned by root, restore ownership before reusing the checkout.

For a hosted measurement run, manually dispatch
`.github/workflows/migration-ci.yml` with `run_performance_preflight=true`
and `migration_ci_run_id` set to a successful push run for the exact selected
commit and branch. The qualifying push workflow currently runs on `main`
and `codex/streamline-ztap`. A PR run cannot supply the push evidence.
The workflow downloads that run's eBPF and Kubernetes
evidence, captures the environment, runs measurements, and verifies the
combined bundle. This dispatch is separate from the required merge checks.

## Evidence contract

The [shared records](../internal/measurement/records.go) include a version 1
`measurement` header with source revision, fixture and mode. Use a clean
checkout for published measurements. The revision identifies the base
commit and cannot reproduce uncommitted changes. The verifier independently
checks each mode against its filename, fixture dimensions and sample rules.
`reference-v1` is the 250/25/2,500 fixture. `continuity-v1` uses one subject,
one policy and two directional rules. Restart and crash retain their separate
version 2 counter schema.

The harness writes ten files under `dist/`.

| File | Mode | Measurement |
| --- | --- | --- |
| `phase5-performance.json` | `warm-changing-apply` | Warm apply, map snapshots and paired `guarded_cold_install_ms` and `guarded_recovery_ms` samples |
| `phase5-agent.json` | `agent-startup` | Initial native-agent activation |
| `phase5-agent-reconcile.json` | `synchronized-reconcile` | Native compile-and-apply reconciliation |
| `phase5-agent-event.json` | `policy-event` | Informer event to active policy epoch |
| `phase5-agent-pod-start.json` | `pod-classification` | New Pod classification |
| `phase5-agent-restart.json` | `sigterm-continuity` | Version 2 directional continuity through orderly restart |
| `phase5-agent-crash.json` | `sigkill-continuity` | Version 2 directional continuity through SIGKILL and delayed API recovery |
| `phase5-agent-resource.json` | `quiet-agent` | Quiet helper CPU and RSS |
| `phase5-packet.json` | `packet-detached-attached` | UDP latency and TCP throughput comparison |
| `phase5-flow.json` | `flow-accounting` | Delivered, rate-limited, and ring-full accounting |

The packet harness repeats each attached measurement with inherited guards
after removing the first engine's pins. It keeps the same subjects, ports,
10,000 UDP round trips and 8 GiB TCP transfer. The `guarded_packet` arrays
are diagnostic. The existing packet gates still compare detached and
leaf-only execution.

After flow accounting, `otlp_loopback` replays the first 1,024 delivered
records three times. It times conversion alone and conversion through local
OTLP HTTP acknowledgment and shutdown. Each sample requires 1,024 records
in both the receiver's `received_records` and the exporter's
`acknowledged_records`. A lost or invalid response fails the sample even
when the receiver read the entire batch. The timer excludes ring reads,
Pod identity lookup, network distance and remote storage. Compare the raw
pairs separately from the sustained decision and loss counters.

The fixed gates are 2 seconds p95 for engine apply and reconciliation,
3 seconds p95 for activation and informer events, 10 µs for the UDP p99
increase, 10% for maximum sampled TCP throughput regression, and 0.10 CPU
cores / 200 MiB for quiet resources. Pod-start classification latency is recorded
separately. Version 2 restart/crash evidence requires sustained outages, zero
observed prohibited packets, growing allowed/reply controls, and identity,
epoch, and directional kernel counters. Historical gap formats remain readable
for their original measurements.

The kind bundle includes `rolling-continuity-{ingress,egress}.jsonl`, version 2
metadata in the retained `rolling-fail-open-evidence.txt` filename, compatible
image replacement/rollback, per-mode new-workload guard transcripts, and explicit
uninstall evidence. The verifier rejects missing zero counters, transient early
connections, mismatched cgroups/epochs, missing outage scenarios, and a missing
recovered allowed control.

The kind gate builds the pre-refactor commit `2e244ab054dc03c1251753dc146d503507886330`
from its Git archive. It rolls back to that agent and forward to the candidate
while both probes run. Version 3 of `rolling-compatible-upgrade.json` records
the revisions reported by the running executables. The verifier checks the
previous revision against the pinned commit above and the candidate against
the measurement revision. It also requires version 2 rollout metadata,
directional probes, guard evidence and explicit uninstall evidence.

Use `--current --commit <full-sha>` with `phase5verify` for current evidence.
Without `--current`, the verifier also recognizes historical bundles using
exact scope descriptions and older image-only records. Versioned measurements
still require matching current hosted evidence when hosted directories are
supplied, even if the verifier infers the revision from the headers. A bundle
cannot mix the two formats. Partial historical captures remain useful for
inspection but cannot pass as a complete run.

The verifier requires the exact artifact set, consistent run and
environment metadata, and the required sample counts. It recomputes percentile,
packet, resource, map-memory, and flow-accounting summaries from retained
samples. Unknown or duplicate JSON fields, duplicate environment keys,
unexpected `phase5-*.json` files, symlinks, and non-regular evidence files
fail verification.

Kernel-map evidence reports calculated bounded-map payload capacity and
kernel-reported memlock where available, with snapshots before warm-up,
after warm-up, and after each of three applies. The cgroup-storage map is
explicitly unbounded per cgroup; bounded maps must retain their exact
generated inventory and dimensions. Repeated applies must not show
unexplained map growth after warm-up.

Hosted Kubernetes evidence binds resource and rollout samples to actual
Pod, container, cgroup, and node identities. It includes the exact fixture,
three quiet five-second resource samples, readiness/status probes, a blocked
TCP egress flow and same-node rollout timestamps. The initial probe uses
source port 18080 and must increase the default-deny counter above its
pre-probe baseline. The post-restart probe reserves port 18083. Its event
must match that port, the client and backend IPv4 addresses, and destination
port 8080. Earlier continuity traffic cannot supply the matching event.
The original unversioned captures required only a nonzero source port.
The guard verifier counts at least eight advancing reports and rejects
successful controls through the recorded end of the outage.

The quiet helper now computes CPU consumption over the interval between
tick samples. Older helper results can understate CPU use because the
denominator included shutdown time. Retained historical values are unchanged.

`memory.current` includes non-RSS charges and is a conservative cgroup-memory
upper bound, distinct from the helper's RSS measurement.

For changes to the producer or verifier contract, review
[`tools/phase5verify`](../tools/phase5verify),
[`tools/phase5probe`](../tools/phase5probe), and the integration-tagged
performance tests in [`internal/enforcer`](../internal/enforcer) and
[`internal/agent`](../internal/agent). Keep the [record definitions](../internal/measurement)
and independent verification rules in sync. Preserve historical identifiers
in the [compatibility checks](../tools/phase5verify/legacy.go).

## CI acceptance

The [Migration CI workflow](../.github/workflows/migration-ci.yml) checks
formatting, lint, vulnerabilities, generated bindings, portable tests,
privileged Linux eBPF integration, the runtime image, and Kubernetes
acceptance in a disposable kind cluster. It also builds the Linux arm64
binary. Privileged jobs run only for trusted repository events.

Go tests and the two trusted kind jobs can start while lint runs. Required
CI still checks their outcomes. Earlier starts can consume additional runner
minutes on failed changes.

The optional hosted performance job requires a successful push run for the
same source commit and branch. It verifies fresh measurement JSON, the
recorded Linux environment, and the downloaded eBPF/Kubernetes transcripts.
It uploads the combined evidence as an Actions artifact retained for 14 days.

### Verify downloaded hosted evidence

Use a checkout of the measured source commit and run the following from the
repository root. The download requires an authenticated GitHub CLI (`gh`)
with access to the repository's Actions artifacts. Replace the four
placeholders with the dispatch run ID, its selected commit and branch, and
the successful push run ID supplied as `migration_ci_run_id`. Take these
expected values from the workflow runs, rather than from the downloaded
evidence itself.

For versioned measurements, the verifier checks the eBPF transcript's
source commit, push run ID, producing job attempt and all four gate markers.
Use the eBPF job's attempt even if a later partial rerun skipped that job.
With the direct CLI, supply `--migration-ci-run-id` and `--ebpf-run-attempt`
alongside the hosted directories. Unversioned historical measurements retain
their original gate-only check. Use the measured revision's verifier for
older versioned transcripts that lack these fields. The markers establish
consistency with the supplied run details. Obtain artifacts from the trusted
workflow itself.

```sh
ztap_measurement_run_id='<dispatch-run-id>'
ztap_migration_run_id='<successful-push-run-id>'
ztap_commit='<full-measured-commit-sha>'
ztap_branch='<selected-branch>'
ztap_evidence_dir="$(mktemp -d)"
ztap_ebpf_attempt="$(gh api "repos/saadshabir/ZTAP/actions/runs/$ztap_migration_run_id/jobs?per_page=100" \
  --jq '.jobs[] | select(.name == "eBPF Verification (Linux)" and .conclusion == "success") | .run_attempt')"

gh run download "$ztap_measurement_run_id" --repo saadshabir/ZTAP \
  --name hosted-performance-preflight-evidence --dir "$ztap_evidence_dir"

make verify-performance \
  PHASE5_REQUIRE_CURRENT=1 PHASE5_EVIDENCE_DIR="$ztap_evidence_dir/dist" \
  PHASE5_EXPECTED_RUN_ID="${ztap_measurement_run_id}-${ztap_commit}" \
  PHASE5_ENVIRONMENT_FILE="$ztap_evidence_dir/performance-preflight-environment.txt" \
  PHASE5_EXPECTED_MIGRATION_RUN_ID="$ztap_migration_run_id" \
  PHASE5_EXPECTED_EBPF_ATTEMPT="$ztap_ebpf_attempt" \
  PHASE5_EXPECTED_COMMIT="$ztap_commit" \
  PHASE5_EXPECTED_REF="refs/heads/$ztap_branch" \
  PHASE5_EXPECTED_WORKFLOW_RUN_ID="$ztap_measurement_run_id" \
  PHASE5_EXPECTED_WORKFLOW_EVENT=workflow_dispatch \
  PHASE5_EXPECTED_WORKFLOW_PATH=.github/workflows/migration-ci.yml \
  PHASE5_EXPECTED_MIGRATION_BRANCH="$ztap_branch" \
  PHASE5_EXPECTED_ENVIRONMENT_ARCH=amd64 \
  PHASE5_HOSTED_EBPF_DIR="$ztap_evidence_dir/dist/hosted-ebpf-engine-evidence" \
  PHASE5_HOSTED_CAPABILITY_DIR="$ztap_evidence_dir/dist/hosted-capability-agent-evidence"
```

The environment file and both hosted directories enable provenance and
transcript validation in addition to the ten measurement JSON files. Success
prints `validated Phase 5 evidence`. Verification reads the retained data;
it does not rerun Linux enforcement and can run on macOS. The downloaded
files remain in `$ztap_evidence_dir`; retain them before the Actions artifact
expires if you need a longer-lived copy.
