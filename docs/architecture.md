# ZTAP architecture contract

Phase 0 records the behavior of `2e244ab054dc03c1251753dc146d503507886330`.
Use this revision for code comparisons. [Performance evidence](performance.md)
identifies its own measured revisions. For a refactor, compare the same input,
committed slot, policy epoch, owners, links and readiness before and after
each failure. Record any intentional change to these observations separately.

The [Phase 6 experiment](phase6.md) found a difference in descendant policy
accounting. The supported engine retains both parent and subject links.

## State owners

| State | Authority and lifetime |
| --- | --- |
| Desired policy and workload facts | Kubernetes supplies NetworkPolicies, Pods, Namespaces and the local Node. [Informers](../internal/agent/informers_linux.go) supply a synchronized local view. Separate cache reads can span resource versions. Events request a full reconciliation. |
| Bootstrap | [Node initializer](../internal/node/bootstrap_linux.go) writes the last verified record in the shared run directory. The agent authenticates its own cgroup at startup. |
| Resolved workloads | The [resolver](../internal/node/resolution_linux.go) returns compiler facts and a fresh map of complete runtime identities from one pass. Only the reconciliation loop uses the lookup cache. Later resolutions cannot change earlier snapshots. |
| Proposed enforcement | The [compiler](../internal/policy/compiler.go) owns subject isolation, quarantine, IPs, rules and diagnostics. [Reconciliation](../internal/enforcer/native_engine.go) adds classifications and passes the policy and owners together as one [candidate](../internal/enforcer/engine.go). Diagnostics stay with the agent. |
| Committed enforcement | The pinned active configuration selects the slot and policy epoch read by the packet programs. [Linux persistence](../internal/enforcer/persistence_linux.go) verifies durable ownership, maps, programs and links. The [engine core](../internal/enforcer/engine_core.go) serializes changes and caches the normalized committed set. |
| Observations | The agent owns readiness, diagnostics and retry timers. [Flow attribution](../internal/agent/flow_attribution_linux.go) associates Pod metadata with epochs around the flip. A log, metric or returned candidate alone cannot establish a commit. |

## Node coverage and bootstrap

Run [the coverage check](deployment.md#install) after rollout. It verifies both
DaemonSets by controller UID and node name against the Linux node inventory.
Custom taints can admit only the initializer. Both processes share a service
account and writable runtime storage, so both must be trusted.
The initializer becomes Ready after its first successful publication. Its
exec probe checks a process-owned lock held by PID 1 in the initializer's
private PID namespace. A stale file or another Pod's publisher cannot
satisfy that check. Failed refreshes preserve the previous verified record.
Readiness imposes no age limit. See [deployment](deployment.md#install)
for the last publication time.

The enforcing CLI enables the inherited guard. At startup the agent checks
file safety, schema, boot ID, node name, nonempty Node UID and host network
namespace cookie. It does not compare the recorded UID to the synchronized
Node UID or enforce a record age limit. It verifies its process against the
Downward API Pod UID. The bootstrap exception permits that container to reach
verified IPv4 TCP API peers. Host-network identities have separate handling.
Refreshing the file does not itself reconfigure a running engine.

Coverage assumes the supported cgroup v2 parents, containerd systemd layout
and [workload restrictions](deployment.md#preflight). Gate first installation
until the guard and classification are in place. Unknown ordinary descendants
of guarded parents are blocked in both directions. Classified, unselected
workloads retain default allow. An unguarded fixture cannot establish these
new-workload guarantees. Pins survive process loss within one boot. Reboot
coverage requires the [pre-runtime gate](deployment.md#reboot-protection-on-systemd-nodes).

## Flow observation

Each [monitor](../internal/flow/monitor.go) owns one reader session after
successful startup. Subscribe before startup to capture the first event.
Cancellation, reader exit and explicit stop all end the session. Stop waits
for reader shutdown, fan-out and discard accounting. A retry opens a new
session. With OTLP flow logging enabled, the agent owns the exclusive ring
reader and distributes events to bounded CLI and exporter subscriptions.
A slow subscriber loses only its own events. The exporter drains queued
events against the existing attribution history, with separate counters
for saturation and shutdown losses. With OTLP disabled, the CLI can open
the ring directly and report discarded userspace records on stderr at
shutdown.

## Candidate validity

1. After cache synchronization, check packet-socket isolation across all
   cached nonterminal, non-host-network Pods, including remote Pods. A
   violation aborts the whole snapshot. Then build the
   local Node, namespace and Pod snapshot. Exclude terminal Pods even as
   peers. Require IPv4 Node information, matching namespaces, unique Pod
   keys and unambiguous nonzero cgroup ownership.
2. Resolve local non-host-network running containers, including init and
   ephemeral containers. Use the runtime UID (verified against the mirror
   identity for static Pods), full containerd ID, relative path, device and
   cgroup ID. Preserve the mirror UID for flow attribution. Reject redirected
   container paths and recheck device and inode on cache hits. A missing CRI ID is pending.
   A reported resolution failure on a selected Pod aborts compilation even
   if some containers resolved. An unselected Pod can contribute just its
   resolved IDs. Unresolved running containers with IDs schedule another
   reconciliation even after success.
3. Apply [policy semantics](policies.md). Offline validation rejects invalid
   input. The agent deduplicates live rejection diagnostics by resource UID
   and generation, so a replacement policy can emit its own diagnostic.
   During live compilation a rejected policy contributes diagnostics
   and direction-specific quarantine for its selected local subjects. If the
   subject selector is unusable, the fallback covers all local Pods in the
   policy namespace except those using `hostNetwork`. Accepted policies still
   contribute rules. Selected IPv6 workloads are quarantined in the affected
   directions. Phase 1 corrected the Phase 0 behavior that accepted an
   exclusion equal to its parent CIDR. Each exclusion must be a strict subnet.
4. Append sorted, unique classifications for all resolved local ordinary
   cgroups. Phase 2 [validates ownership](../internal/enforcer/candidate.go)
   and capacity on the completed native candidate before dry run or apply.
   Every subject must be classified and each classification must have exactly
   one complete owner. Limits are 16,384 subjects, 16,384 classifications
   and 16,384 rule entries including Node and self addresses. Dry run skips
   kernel and durable state checks and never reports ready.
5. Linux independently checks the candidate against the installed guard. Before
   accepting even an identical snapshot, check committed subjects **and**
   classifications against durable owners. A live owner must match current
   identity facts. Missing or inconsistent live evidence defers the entire
   candidate. Confirmed disappearance permits retirement, but a stale proposal
   that still names the departed owner must be refreshed. A verified live
   workload can lose its isolation while remaining classified. Linux reopens
   each relative path under its cgroup root for classification and verifies
   the actual descriptor used to attach subject programs.

## Publication and recovery

The commit point is the successful active configuration flip. In Phase 3 the
[engine](../internal/enforcer/engine_core.go) alone performs the flip. It
returns an [application result](../internal/enforcer/engine.go) alongside
any error. Reconciliation carries this result separately from the compiled
proposal and its diagnostics.

| Disposition | Kernel outcome |
| --- | --- |
| `NotCommitted` | The attempt did not publish or accept the proposal. This includes validation failures, blocked cleanup retries and failed flips. Dry run also leaves the result at this zero value. |
| `Unchanged` | Validation and required cleanup succeeded and the normalized proposal matches the active policy. No flip occurred. |
| `Committed` | The engine flipped the active configuration exactly once. The new policy remains active even if lifecycle publication fails. |

Once the engine acquires its transaction lock, it sets `StateKnown` on the
result. `Epoch` identifies the active policy at return and `CleanupPending`
covers both inactive slots and links awaiting removal. Epoch zero means the
first commit has yet to occur. Dry runs and errors before entering the
transaction leave `StateKnown` false. A failed lifecycle write never authorizes
rollback. Shutdown and failed adoption close local handles. Rollback and
retirement explicitly remove only uncommitted or obsolete links.

When flow export is enabled, the agent prepares the Pod index before applying.
The engine locks attribution readers across the flip and metadata installation.
A failed flip only releases the lock. An unchanged epoch can refresh mirror Pod
metadata with a monotonic cutoff that excludes earlier buffered records from
the new identity. If the clock fails, that epoch remains unattributed until a
successful refresh restores its history entry in place. Export, lifecycle
updates and cleanup run outside the lock.

| Observation | Effect |
| --- | --- |
| Resolution, compilation or validation fails | No new policy is published. An apply error can return the proposed set for diagnostics. |
| Encoded subjects, Node IPs, self IPs, rules and classifications match | Preserve slot, epoch and reply state. Pending cleanup, metadata refresh and lifecycle publication can still run or fail. |
| Any encoded component changes, including classification alone | Populate the inactive slot and attach missing subject links before flipping. A successful flip advances the epoch once and invalidates old epoch reply state. Classification alone needs no new subject link. |
| Population, attachment or flip fails | Keep the prior active configuration. Attempt candidate cleanup and retry outstanding cleanup before reuse. |
| Lifecycle publication fails after the flip | Return an error with the new set committed. An identical retry republishes status without another flip. |
| Retired readers remain or clearing fails | Defer slot cleanup. Successful publication stands. Wait for quiescence before reuse. |

[Agent startup](../internal/agent/agent_linux.go) binds each informer to its
typed lister once. [Snapshots](../internal/agent/snapshot_linux.go) read only
these caches and local filesystem facts. The [loop](../internal/agent/reconcile_linux.go)
logs `transient_resolution=true` for selected running containers whose exact
scope is missing. Malformed identities, unsupported runtimes and inaccessible
paths require corrected inputs. This classification leaves scheduling intact.

The first reconciliation exits on ordinary errors. Uncertain committed
identity retries even at startup. Later failures clear readiness and retry
with backoff from one second to one minute without requiring another event.
`apply_error` preserves prior policy gauges. With `status_error`, the
candidate is active and the agent updates enforcement gauges and classification
timing while withholding readiness and the success timestamp. Successful
enforcement with quarantined subjects remains unready.

On restart, recover pins before informer sync. Verify the boot, ABI 3,
packet semantics 2, inventory, owners and link targets. A populated inactive
slot cannot supersede the active configuration. A missing ingress or egress
link pin prevents adoption while the committed subject's cgroup is live.
Recovery tolerates missing pins when the kernel confirms that the cgroup
has disappeared or been replaced. An informer omission alone is insufficient.

Compatible interrupted program updates can resume using the pinned generation
registry. Treat the opposite slot as pending cleanup
even if it appears empty. During downtime the last commit remains effective
and unseen Kubernetes changes cannot take effect.

## Regression checks

Run `go test ./...` on Linux for all unit checks. Other platforms omit the
Linux-only packages and files. The [integration gates](development.md#test-layers)
exercise actual kernel objects and cluster continuity separately.

| Boundary | Characterization tests |
| --- | --- |
| Candidate equivalence, ownership conflicts and dry-run capacity | [Normalized slots and identities](../internal/enforcer/native_engine_test.go), [container replacement](../internal/node/workload_index_linux_test.go), [agent loop and limits](../internal/agent/agent_linux_test.go) |
| Incomplete and recovered identities | [Running status](../internal/node/recovered_identity_linux_test.go), [live owners and replacement](../internal/enforcer/recovered_subject_linux_integration_test.go) |
| Identical and classification-only sets, interrupted slots, flip and lifecycle failures | [Recovered engine](../internal/enforcer/recovery_test.go), [transaction ordering](../internal/enforcer/engine_core_test.go) |
| Publication, flow identity and operator-visible state | [Kernel decisions after status failure](../internal/enforcer/engine_linux_integration_test.go), [attribution barrier](../internal/agent/flow_attribution_linux_test.go), [readiness and metrics](../internal/agent/agent_linux_test.go) |
| Guarded versus unguarded candidates and interrupted upgrades | [Guard precondition](../internal/enforcer/engine_linux_test.go), [privileged checkpoint recovery](../internal/enforcer/guard_linux_integration_test.go) |
| Accepted and rejected policies, quarantine and capacity | [Offline and live agreement](../internal/policy/differential_test.go), [offline inputs](../internal/policy/native_test.go), [compiler](../internal/policy/compiler_test.go) |
