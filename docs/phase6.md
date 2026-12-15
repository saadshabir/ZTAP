# Phase 6 — Inherited-only enforcement

**Decision — retain the current datapath.** An exact socket ID sufficed for
the delivery checks below, but it changed which policy decisions operators
can observe. The experiment also leaves the durable upgrade path unresolved.
Do not deploy this object or use it to replace pinned programs.

## Reproduce

Run `make phase6` on a disposable Linux Docker host or VM with cgroup v2,
bpffs, BPF link support, clang 18 and Go. Use matching arm64 or amd64 host
and Docker architectures. The target checks the generated control, builds
the [experimental object](../bpf/tests/phase6/inherited.c) and runs the
[comparison](../internal/enforcer/phase6_linux_test.go) in a privileged
container with a private cgroup namespace, a fresh bpffs mount and loopback
networking. Only temporary build outputs are bind-mounted, read-only.
The test explicitly expects the observed accounting difference. A green run
means the finding reproduced.

The control loads the shipped object with three parent links and two links
on the selected workload. The trial loads only socket creation and two
inherited packet programs. It drops the direct entry points and cgroup
storage map before loading. Both use the same parser, policy lookup, reply
tracking, guard exceptions and two independent slot reads. The trial calls
policy after a successful guard check, including on bootstrap exceptions.
Neither fixture uses the production pin directory or agent.

## What changed

A previously unknown child of a selected cgroup sent and received one UDP
probe with no matching rule. Both fixtures blocked delivery in both directions
and recorded one guard block per direction under the child's ID. The control
also recorded one default denial per direction and emitted an egress denial
under the selected parent's ID. The trial recorded zero subject denials and
emitted no subject events. This repeated under both supported parent layouts.

The direct hook inherits its attachment identity. The trial stops at the
failed classification and has no direct attachment from which to obtain the
ancestor identity. These counts describe hook decisions. Two decisions do
not imply two packets. Preserving that attribution would require extra work
to resolve ancestor subjects, or an explicit change to the observation
contract. The experiment found no delivery difference in these cases.

## Scope of evidence

- The kernel verifier accepted both collections. The fixture created sockets
  before and after link installation, checked a late workload before and
  after classification, and exercised selected UDP ingress and egress,
  TCP connect, accept and replies, node bypass, bootstrap TCP and denied
  bootstrap UDP. Host exceptions used an exact owner and the test network
  namespace cookie.
- The harness closed the original link descriptors and reopened pins to
  verify target IDs. It checked a UDP rule changing from deny to allow to
  deny, then alternated the two snapshots 100 times under traffic. Allowed
  streams and replies advanced with zero observed prohibited deliveries.
- With one selected workload, the control used five programs, five links
  and 22 maps. The trial used three programs, three links and 21 maps.
  The harness counts distinct kernel map IDs after the final flip, including
  the active configuration's inner map. The trial saves two links per
  selected workload. It leaves classification, owner validation, parent
  recovery, slot retirement and the reboot gate in place. It also adds a
  policy lookup for classified unselected traffic. Object counts alone
  do not establish lower memory use or maintenance cost.

## Local measurements

One run against `614709a4f01c362df95a64fdb59937ca4b24d4ee` on Linux
`7.2.12-orbstack-00394-gbecdd6130068` arm64, Go 1.27.5 and clang 18.1.8.
The short layout is `kubepods.slice`. The nested layout is
`kubelet.slice/kubelet-kubepods.slice`.

| Layout | Path | UDP p99 (µs) | TCP (Mbit/s) | 100 flips (ms) |
| --- | --- | ---: | ---: | ---: |
| Short | Control | 14.250 | 47,669 | 12.05 |
| Short | Inherited | 12.875 | 51,568 | 12.43 |
| Nested | Control | 15.083 | 49,806 | 13.66 |
| Nested | Inherited | 15.917 | 47,402 | 11.72 |

Each row measures 10,000 loopback round trips, one 32 MiB transfer and
cumulative quiescence plus publication time for prepopulated slots. The
timer excludes pacing, compilation, owner validation and slot population.
These samples do not establish a speedup or production capacity.

## Stop condition and remaining evidence

The observation difference and unsupported recovery format prevent adoption.
The [persistent store](../internal/enforcer/persistence_linux.go) expects
direct program identities, storage and per-subject link records. Reopening
fixture links does not exercise full agent recovery. No live conversion was
attempted. Removing the experiment requires no production rollback.

Revisit only after resolving the attribution contract. Before adoption,
independently test process loss and adoption, gated reboot before runtime
startup, interruption and rollback at every durable migration step, and
multi-node Kubernetes traffic on both layouts. Keep traffic gated through
any incompatible conversion until ownership and enforcement are verified.
Compare representative packet and full update costs, memory and maintained
lifecycle code before deciding whether to replace the current path.
