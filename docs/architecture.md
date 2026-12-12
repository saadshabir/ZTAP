# ZTAP architecture contract

Phase 0 records the behavior of `2e244ab054dc03c1251753dc146d503507886330`.
Use this revision for code comparisons. [Performance evidence](performance.md)
identifies its own measured revisions. For a refactor, compare the same input,
committed slot, policy epoch, owners, links and readiness before and after
each failure. Record any intentional change to these observations separately.

## State owners

| State | Authority and lifetime |
| --- | --- |
| Desired policy and workload facts | Kubernetes supplies NetworkPolicies, Pods, Namespaces and the local Node. [Informers](../internal/cli/native_agent_linux.go) supply a synchronized local view. Separate cache reads can span resource versions. Events request a full reconciliation. |
| Bootstrap | [Node initializer](../internal/cli/node_init_linux.go) writes the last verified record in the shared run directory. The agent authenticates its own cgroup at startup. |
| Resolved workloads | The [resolver](../internal/cli/k8s_policy_snapshot_linux.go) returns compiler facts and a fresh map of complete runtime identities from one pass. Only the reconciliation loop uses the lookup cache. Later resolutions cannot change earlier snapshots. |
| Proposed enforcement | The [compiler](../internal/policy/compiler.go) owns subject isolation, quarantine, IPs, rules and diagnostics. [Reconciliation](../internal/enforcer/native_engine.go) adds classifications and passes the policy and owners together as one [candidate](../internal/enforcer/engine.go). Diagnostics stay with the agent. |
| Committed enforcement | The pinned active configuration selects the slot and policy epoch read by the packet programs. [Linux persistence](../internal/enforcer/persistence_linux.go) verifies durable ownership, maps, programs and links. The [engine core](../internal/enforcer/engine_core.go) serializes changes and caches the normalized committed set. |
| Observations | The agent owns readiness, diagnostics and retry timers. [Flow attribution](../internal/cli/flow_attribution_linux.go) associates Pod metadata with epochs around the flip. A log, metric or returned candidate alone cannot establish a commit. |

## Node coverage and bootstrap

Check [both DaemonSets by node name](deployment.md#install) against the intended
workload nodes. Custom taints can admit only the initializer. Both processes
share a service account and writable runtime storage, so both must be trusted.
The initializer periodically refreshes its record. Failed refreshes can leave
the previous successful record in place. Process liveness gives no freshness
bound.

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
   input. During live compilation a rejected policy contributes diagnostics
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

The commit point is the successful active configuration flip. The optional
epoch callback must execute and return the flip result for a change. It gets
a nil flip for an identical set. The current API returns an error without an
explicit commit disposition.

| Observation | Effect |
| --- | --- |
| Resolution, compilation or validation fails | No new policy is published. An apply error can return the proposed set for diagnostics. |
| Encoded subjects, Node IPs, self IPs, rules and classifications match | Preserve slot, epoch and reply state. Pending cleanup, metadata refresh and lifecycle publication can still run or fail. |
| Any encoded component changes, including classification alone | Populate the inactive slot and attach missing subject links before flipping. A successful flip advances the epoch once and invalidates old epoch reply state. Classification alone needs no new subject link. |
| Population, attachment or flip fails | Keep the prior active configuration. Attempt candidate cleanup and retry outstanding cleanup before reuse. |
| Lifecycle publication fails after the flip | Return an error with the new set committed. An identical retry republishes status without another flip. |
| Retired readers remain or clearing fails | Defer slot cleanup. Successful publication stands. Wait for quiescence before reuse. |

The first reconciliation exits on ordinary errors. Uncertain committed
identity retries even at startup. Later failures clear readiness with
`apply_error` and retry with backoff from one second to one minute without requiring another event.
Successful enforcement with quarantined subjects remains unready. Readiness
alone cannot distinguish the two sides of a failed apply.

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
| Candidate equivalence, ownership conflicts and dry-run capacity | [Normalized slots and identities](../internal/enforcer/native_engine_test.go), [container replacement](../internal/cli/workload_index_linux_test.go), [agent loop and limits](../internal/cli/native_agent_linux_test.go) |
| Incomplete and recovered identities | [Running status](../internal/cli/recovered_identity_linux_test.go), [live owners and replacement](../internal/enforcer/recovered_subject_linux_integration_test.go) |
| Identical and classification-only sets, interrupted slots, flip and lifecycle failures | [Recovered engine](../internal/enforcer/recovery_test.go), [transaction ordering](../internal/enforcer/engine_core_test.go) |
| Guarded versus unguarded candidates and interrupted upgrades | [Guard precondition](../internal/enforcer/engine_linux_test.go), [privileged checkpoint recovery](../internal/enforcer/guard_linux_integration_test.go) |
| Accepted and rejected policies, quarantine and capacity | [Offline inputs](../internal/policy/native_test.go), [compiler](../internal/policy/compiler_test.go) |
