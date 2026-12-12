//go:build linux && integration
// +build linux,integration

package enforcer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/saadshabir/ZTAP/internal/flow"
	"github.com/saadshabir/ZTAP/internal/policy"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestLinuxEngineRejectsIncompatibleCgroupProgram(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	foreign, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name:       "ztap_foreign_cgroup_skb",
		Type:       ebpf.CGroupSKB,
		AttachType: ebpf.AttachCGroupInetEgress,
		Instructions: asm.Instructions{
			asm.LoadImm(asm.R0, 1, asm.DWord),
			asm.Return(),
		},
		License: "GPL",
	})
	if err != nil {
		t.Fatalf("load foreign cgroup program: %v", err)
	}
	t.Cleanup(func() { _ = foreign.Close() })
	foreignLink, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroup,
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: foreign,
	})
	if err != nil {
		t.Fatalf("attach foreign cgroup program: %v", err)
	}
	t.Cleanup(func() { _ = foreignLink.Close() })

	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	_, err = engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, 80), Owners: owners})
	if errors.Is(err, ebpf.ErrNotSupported) {
		t.Skipf("kernel cannot query cgroup programs: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "incompatible program") {
		t.Fatalf("engine apply error = %v, want incompatible attachment failure", err)
	}
}

func TestLinuxEnginePublishesLifecycleStatus(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	zero := uint32(0)
	var status bpfAgentStatus
	if err := engine.store.maps[engineAgentStatusPinName].Lookup(&zero, &status); err != nil {
		t.Fatalf("read starting agent status: %v", err)
	}
	if status.SchemaVersion != engineAgentStatusSchema || status.LifecycleState != engineStateStarting || status.AgentEpoch != 42 || status.HeartbeatNS == 0 {
		t.Fatalf("starting agent status = %+v", status)
	}

	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, 80), Owners: owners}); err != nil {
		t.Fatalf("apply policy: %v", err)
	}
	var enforcing bpfAgentStatus
	if err := engine.store.maps[engineAgentStatusPinName].Lookup(&zero, &enforcing); err != nil {
		t.Fatalf("read enforcing agent status: %v", err)
	}
	if enforcing.SchemaVersion != engineAgentStatusSchema || enforcing.LifecycleState != engineStateEnforcing || enforcing.AgentEpoch != 42 || enforcing.HeartbeatNS == 0 {
		t.Fatalf("enforcing agent status = %+v", enforcing)
	}
	if enforcing.HeartbeatNS < status.HeartbeatNS {
		t.Fatalf("heartbeat moved backwards: starting=%d enforcing=%d", status.HeartbeatNS, enforcing.HeartbeatNS)
	}
}

type failingLifecycleStore struct {
	*linuxEngineStore
	err error
}

func (s failingLifecycleStore) MarkEnforcing() error { return s.err }

func TestLinuxEngineStatusFailureKeepsCommittedLinksAndEpoch(t *testing.T) {
	requireLinuxEBPFRoot(t)
	cgroup := createTestCgroup(t)
	id := mustCgroupID(t, cgroup)
	listener := listenEngineTestUDP(t)
	port := uint16(listener.LocalAddr().(*net.UDPAddr).Port)
	candidate := Candidate{Policy: engineTestPolicySet(t, id, port), Owners: cgroupOwners(t, cgroup)}
	engine := newLinuxEngineForTest(t)
	statusErr := errors.New("injected lifecycle failure")
	engine.engineCore.store = failingLifecycleStore{engine.store, statusErr}
	got, err := engine.Apply(t.Context(), candidate)
	if !errors.Is(err, statusErr) || got != (ApplyResult{Disposition: Committed, Epoch: 1, StateKnown: true}) {
		t.Fatalf("apply with lifecycle failure = %+v, %v", got, err)
	}
	// Verify the actual pinned configuration and packet decision before retry.
	snapshot, err := engine.MetricsSnapshot(t.Context())
	if err != nil || snapshot.ActivePolicyEpoch != got.Epoch || snapshot.CleanupPending {
		t.Fatalf("kernel metrics = %+v, %v", snapshot, err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	runUDPSendHelperInCgroup(t, cgroup, listener.LocalAddr().String())
	event := readFlowEvent(t, reader, port, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, got.Epoch, id)
	assertEngineUDPDelivery(t, listener, true)

	engine.engineCore.store = engine.store
	retry, err := engine.Apply(t.Context(), candidate)
	if err != nil || retry != (ApplyResult{Disposition: Unchanged, Epoch: got.Epoch, StateKnown: true}) {
		t.Fatalf("status retry = %+v, %v", retry, err)
	}
}

func TestLinuxEnginePublishesStoppingLifecycleStatus(t *testing.T) {
	requireLinuxEBPFRoot(t)

	engine := newLinuxEngineForTest(t)
	status, err := ebpf.LoadPinnedMap(engine.store.agentStatusPin, nil)
	if err != nil {
		t.Fatalf("open pinned agent status map: %v", err)
	}
	t.Cleanup(func() { _ = status.Close() })
	if err := engine.Close(); err != nil {
		t.Fatalf("close engine: %v", err)
	}

	zero := uint32(0)
	var stopping bpfAgentStatus
	if err := status.Lookup(&zero, &stopping); err != nil {
		t.Fatalf("read stopping agent status: %v", err)
	}
	if stopping.SchemaVersion != engineAgentStatusSchema || stopping.LifecycleState != engineStateStopping || stopping.AgentEpoch != 42 || stopping.HeartbeatNS == 0 {
		t.Fatalf("stopping agent status = %+v", stopping)
	}
	if _, err := os.Lstat(engine.store.agentStatusPin); err != nil {
		t.Fatalf("agent status pin was lost after close: %v", err)
	}
}

func TestLinuxEngineMetricsSnapshotReadsStableCounters(t *testing.T) {
	requireLinuxEBPFRoot(t)

	engine := newLinuxEngineForTest(t)
	snapshot, err := engine.MetricsSnapshot(context.Background())
	if err != nil {
		t.Fatalf("initial engine metrics snapshot: %v", err)
	}
	if snapshot.ActivePolicyEpoch != 0 || len(snapshot.Decisions) != 48 || len(snapshot.EventDrops) != 2 {
		t.Fatalf("initial engine metrics snapshot = %+v, want epoch 0, 48 decisions, 2 drops", snapshot)
	}
	for _, decision := range snapshot.Decisions {
		if decision.Count != 0 {
			t.Fatalf("initial decision metric %+v has non-zero count", decision)
		}
	}
	for _, drop := range snapshot.EventDrops {
		if drop.Count != 0 {
			t.Fatalf("initial event-drop metric %+v has non-zero count", drop)
		}
	}

	snapshot, err = engine.MetricsSnapshot(context.Background())
	if err != nil {
		t.Fatalf("second engine metrics snapshot: %v", err)
	}
	if snapshot.ActivePolicyEpoch != 0 {
		t.Fatalf("second engine active epoch = %d, want 0 before apply", snapshot.ActivePolicyEpoch)
	}
}

func TestLinuxEngineDirectionAndBypassSemantics(t *testing.T) {
	requireLinuxEBPFRoot(t)

	root := createTestCgroup(t)
	selected := createSubCgroup(t, root, "selected")
	selectedChild := createSubCgroup(t, selected, "selected-child")
	unselected := createSubCgroup(t, root, "unselected")
	selectedID := mustCgroupID(t, selected)
	allowedListener := listenEngineTestUDP(t)
	deniedListener := listenEngineTestUDP(t)
	allowedPort := uint16(allowedListener.LocalAddr().(*net.UDPAddr).Port)
	deniedPort := uint16(deniedListener.LocalAddr().(*net.UDPAddr).Port)

	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, selected)
	initial := engineTestPolicySet(t, selectedID, allowedPort)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: initial, Owners: owners}); err != nil {
		t.Fatalf("apply initial policy: %v", err)
	}
	stableMaps := snapshotEngineMaps(t, engine)
	flowMap := engine.store.maps[engineFlowEventsPinName]
	reader, err := ringbuf.NewReader(flowMap)
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	runUDPSendHelperInCgroup(t, selected, fmt.Sprintf("127.0.0.1:%d", allowedPort))
	event := readFlowEvent(t, reader, allowedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, selectedID)
	assertEngineUDPDelivery(t, allowedListener, true)

	runUDPSendHelperInCgroup(t, selected, fmt.Sprintf("127.0.0.1:%d", deniedPort))
	event = readFlowEvent(t, reader, deniedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 1, selectedID)
	assertEngineUDPDelivery(t, deniedListener, false)
	assertEngineDecisionCountAtLeast(t, engine.store.maps["decision_counts"], flow.ReasonRule, flow.DirectionEgress, flow.ActionAllowed, 1)
	assertEngineDecisionCountAtLeast(t, engine.store.maps["decision_counts"], flow.ReasonDefaultDeny, flow.DirectionEgress, flow.ActionBlocked, 1)

	// Descendants inherit both the program and the selected attachment identity.
	runUDPSendHelperInCgroup(t, selectedChild, fmt.Sprintf("127.0.0.1:%d", deniedPort))
	event = readFlowEvent(t, reader, deniedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 1, selectedID)
	assertEngineUDPDelivery(t, deniedListener, false)

	// A sibling outside the selected attachment remains unselected.
	runUDPSendHelperInCgroup(t, unselected, fmt.Sprintf("127.0.0.1:%d", deniedPort))
	assertEngineUDPDelivery(t, deniedListener, true)

	// Ingress is not isolated by the egress-only candidate.
	ingressPort := reserveUDPPort(t)
	if !runUDPReceiveHelperInCgroup(t, selected, int(ingressPort)) {
		t.Fatal("egress-only subject did not receive an ingress datagram")
	}
	event = readFlowEvent(t, reader, uint16(ingressPort), flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonUnisolated, 1, selectedID)

	// A quarantined direction blocks an ordinary matching rule.
	quarantined := engineTestPolicySet(t, selectedID, allowedPort)
	quarantined.Subjects[0].Quarantined = policy.DirectionEgress
	if _, err := engine.Apply(context.Background(), Candidate{Policy: quarantined, Owners: owners}); err != nil {
		t.Fatalf("apply quarantine candidate: %v", err)
	}
	assertEngineMapsStable(t, engine, stableMaps)
	if engine.store.maps[engineFlowEventsPinName] != flowMap {
		t.Fatal("flow ring map changed across policy updates")
	}
	runUDPSendHelperInCgroup(t, selected, fmt.Sprintf("127.0.0.1:%d", allowedPort))
	event = readFlowEvent(t, reader, allowedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonQuarantine, 2, selectedID)
	assertEngineUDPDelivery(t, allowedListener, false)

	// Documented bypasses stay available even when the direction is quarantined.
	nodeBypass := compileEngineTestPolicySet(t, []uint64{selectedID}, []string{"Egress"}, []uint16{allowedPort}, nil,
		[]netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil)
	nodeBypass.Subjects[0].Quarantined = policy.DirectionEgress
	if _, err := engine.Apply(context.Background(), Candidate{Policy: nodeBypass, Owners: owners}); err != nil {
		t.Fatalf("apply Node bypass candidate: %v", err)
	}
	assertEngineMapsStable(t, engine, stableMaps)
	runUDPSendHelperInCgroup(t, selected, fmt.Sprintf("127.0.0.1:%d", allowedPort))
	event = readFlowEvent(t, reader, allowedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonNodeBypass, 3, selectedID)
	assertEngineUDPDelivery(t, allowedListener, true)

	selfBypass := compileEngineTestPolicySet(t, []uint64{selectedID}, []string{"Egress"}, []uint16{allowedPort}, nil, nil,
		[]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	selfBypass.Subjects[0].Quarantined = policy.DirectionEgress
	if _, err := engine.Apply(context.Background(), Candidate{Policy: selfBypass, Owners: owners}); err != nil {
		t.Fatalf("apply self-bypass candidate: %v", err)
	}
	assertEngineMapsStable(t, engine, stableMaps)
	runUDPSendHelperInCgroup(t, selected, fmt.Sprintf("127.0.0.1:%d", allowedPort))
	event = readFlowEvent(t, reader, allowedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonSelfBypass, 4, selectedID)
	assertEngineUDPDelivery(t, allowedListener, true)
	assertEngineDecisionCountAtLeast(t, engine.store.maps["decision_counts"], flow.ReasonRule, flow.DirectionEgress, flow.ActionAllowed, 1)
	assertEngineDecisionCountAtLeast(t, engine.store.maps["decision_counts"], flow.ReasonDefaultDeny, flow.DirectionEgress, flow.ActionBlocked, 1)
	assertEngineDecisionCountAtLeast(t, engine.store.maps["decision_counts"], flow.ReasonQuarantine, flow.DirectionEgress, flow.ActionBlocked, 1)
	assertEngineDecisionCountAtLeast(t, engine.store.maps["decision_counts"], flow.ReasonNodeBypass, flow.DirectionEgress, flow.ActionAllowed, 1)
	assertEngineDecisionCountAtLeast(t, engine.store.maps["decision_counts"], flow.ReasonSelfBypass, flow.DirectionEgress, flow.ActionAllowed, 1)
}

func TestLinuxEnginePolicyDeletionRemovesSelectedContribution(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	allowedListener := listenEngineTestUDP(t)
	deletedListener := listenEngineTestUDP(t)
	allowedPort := uint16(allowedListener.LocalAddr().(*net.UDPAddr).Port)
	deletedPort := uint16(deletedListener.LocalAddr().(*net.UDPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, allowedPort), Owners: owners}); err != nil {
		t.Fatalf("apply selected policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", allowedPort))
	event := readFlowEvent(t, reader, allowedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)
	assertEngineUDPDelivery(t, allowedListener, true)

	// An empty policy set is the engine-level representation of deleting the
	// last policy selecting this cgroup. It must clear both the active slot's
	// contents and the process-owned cgroup attachment before the next epoch.
	if _, err := engine.Apply(context.Background(), Candidate{Policy: policy.PolicySet{NodeIPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, Owners: owners}); err != nil {
		t.Fatalf("apply policy deletion: %v", err)
	}
	if len(engine.links) != 0 {
		t.Fatalf("policy deletion retained %d active cgroup links", len(engine.links))
	}
	if len(engine.orphanLinks) != 0 {
		t.Fatalf("policy deletion retained orphan cgroup links: %#v", engine.orphanLinks)
	}
	activeSlot := engine.engineCore.active.Slot
	retiredSlot := activeSlot ^ 1
	assertEnginePolicySlotEmpty(t, engine, activeSlot)
	assertEngineSlotEmpty(t, engine, retiredSlot)
	wantNode := nodeBypassKey{Slot: activeSlot, Address: [4]byte{127, 0, 0, 1}}
	var nodeKey nodeBypassKey
	var nodeValue uint8
	iter := engine.store.maps["node_bypass"].Iterate()
	var activeNodeEntries int
	for iter.Next(&nodeKey, &nodeValue) {
		if nodeKey.Slot != activeSlot {
			continue
		}
		if nodeKey != wantNode {
			t.Fatalf("policy deletion retained unexpected active node bypass: %+v", nodeKey)
		}
		activeNodeEntries++
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iterate active node bypass entries: %v", err)
	}
	if activeNodeEntries != 1 {
		t.Fatalf("active node bypass entries = %d, want exactly the configured node IP", activeNodeEntries)
	}

	// With the attachment removed, traffic to a port that was never allowed by
	// the deleted policy is no longer subject to that policy's default deny.
	runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", deletedPort))
	assertEngineUDPDelivery(t, deletedListener, true)
}

func TestLinuxEnginePolicyDeletionPreservesRemainingContribution(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	retainedListener := listenEngineTestUDP(t)
	deletedListener := listenEngineTestUDP(t)
	retainedPort := uint16(retainedListener.LocalAddr().(*net.UDPAddr).Port)
	deletedPort := uint16(deletedListener.LocalAddr().(*net.UDPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	combined := compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Egress"},
		[]uint16{retainedPort, deletedPort}, nil, nil, nil)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: combined, Owners: owners}); err != nil {
		t.Fatalf("apply combined policy contributions: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", retainedPort))
	event := readFlowEvent(t, reader, retainedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)
	assertEngineUDPDelivery(t, retainedListener, true)

	runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", deletedPort))
	event = readFlowEvent(t, reader, deletedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)
	assertEngineUDPDelivery(t, deletedListener, true)

	remaining := compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Egress"},
		[]uint16{retainedPort}, nil, nil, nil)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: remaining, Owners: owners}); err != nil {
		t.Fatalf("apply policy after deleting one contribution: %v", err)
	}
	if len(engine.links) != 1 {
		t.Fatalf("remaining policy retained %d active cgroup links, want 1", len(engine.links))
	}
	if len(engine.orphanLinks) != 0 {
		t.Fatalf("remaining policy left orphan links: %#v", engine.orphanLinks)
	}

	runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", retainedPort))
	event = readFlowEvent(t, reader, retainedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 2, cgroupID)
	assertEngineUDPDelivery(t, retainedListener, true)

	runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", deletedPort))
	event = readFlowEvent(t, reader, deletedPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 2, cgroupID)
	assertEngineUDPDelivery(t, deletedListener, false)
}

func TestLinuxEngineIngressDirectionSpecificDeny(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	descendant := createSubCgroup(t, cgroup, "selected-child")
	cgroupID := mustCgroupID(t, cgroup)
	allowedPort := uint16(reserveUDPPort(t))
	deniedPort := uint16(reserveUDPPort(t))
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	set := engineIngressPolicySet(t, cgroupID, allowedPort)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("apply ingress policy: %v", err)
	}
	if got := set.Subjects[0].Isolated; got != policy.DirectionIngress {
		t.Fatalf("compiled isolation mask = %d, want ingress only", got)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	if !runUDPReceiveHelperInCgroup(t, cgroup, int(allowedPort)) {
		t.Fatal("ingress rule did not deliver the allowed datagram")
	}
	event := readFlowEvent(t, reader, allowedPort, flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)

	if runUDPReceiveHelperInCgroup(t, cgroup, int(deniedPort)) {
		t.Fatal("ingress default-deny rule delivered an unlisted datagram")
	}
	event = readFlowEvent(t, reader, deniedPort, flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 1, cgroupID)

	if !runUDPReceiveHelperInCgroup(t, descendant, int(allowedPort)) {
		t.Fatal("descendant ingress rule did not deliver the allowed datagram")
	}
	event = readFlowEvent(t, reader, allowedPort, flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)

	if runUDPReceiveHelperInCgroup(t, descendant, int(deniedPort)) {
		t.Fatal("descendant ingress default-deny rule delivered an unlisted datagram")
	}
	event = readFlowEvent(t, reader, deniedPort, flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 1, cgroupID)
}

func TestLinuxEngineNamedDestinationPort(t *testing.T) {
	requireLinuxEBPFRoot(t)
	cgroup := createTestCgroup(t)
	id := mustCgroupID(t, cgroup)
	allowedListener, blockedListener := listenEngineTestUDP(t), listenEngineTestUDP(t)
	allowed := uint16(allowedListener.LocalAddr().(*net.UDPAddr).Port)
	blocked := uint16(blockedListener.LocalAddr().(*net.UDPAddr).Port)
	ports := []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromString("dns"))}}
	policies := []policy.NativeNetworkPolicy{{
		NetworkPolicy: &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "dns"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "client"}},
				Ingress:     []networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "127.0.0.0/8"}}}, Ports: ports}},
				Egress:      []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "server"}}}}, Ports: ports}},
			},
		}}}
	declaredPorts := map[policy.NamedPort]uint16{{Name: "dns", Protocol: policy.ProtocolUDP}: allowed}
	input := policy.ResolutionInput{
		NodeIPs:    []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		Namespaces: []policy.ResolvedNamespace{{Name: "default"}},
		Pods: []policy.ResolvedPod{
			{Name: "client", Local: true, CgroupIDs: []uint64{id}, Labels: map[string]string{"app": "client"}, NamedPorts: declaredPorts},
			{Name: "server", PodIPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Labels: map[string]string{"app": "server"}, NamedPorts: declaredPorts},
		},
	}
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	result, err := ReconcileNativePolicySnapshot(t.Context(), engine, policies, ResolutionSnapshot{ResolutionInput: input, Owners: owners})
	if err != nil || len(result.Rejected) != 0 {
		t.Fatalf("apply named ports: %v, rejected: %+v", err, result.Rejected)
	}
	runUDPSendHelperInCgroup(t, cgroup, allowedListener.LocalAddr().String())
	assertEngineUDPDelivery(t, allowedListener, true)
	runUDPSendHelperInCgroup(t, cgroup, blockedListener.LocalAddr().String())
	assertEngineUDPDelivery(t, blockedListener, false)
	for _, listener := range []*net.UDPConn{allowedListener, blockedListener} {
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !runUDPReceiveHelperInCgroup(t, cgroup, int(allowed)) || runUDPReceiveHelperInCgroup(t, cgroup, int(blocked)) {
		t.Fatal("ingress did not distinguish the declared port from the undeclared port")
	}
}

func TestLinuxEngineRejectsIPv6ForIsolatedSubject(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	port := reserveUDPPort(t)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, uint16(port)), Owners: owners}); err != nil {
		t.Fatalf("apply IPv4-only policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	// The native engine deliberately returns the IPv6 decision before parsing
	// transport headers, so the versioned event carries a zero destination port.
	runUDP6SendHelperInCgroup(t, cgroup, fmt.Sprintf("[::1]:%d", port))
	event := readFlowEvent(t, reader, 0, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	if event.Family != 6 {
		t.Fatalf("IPv6 event family = %d, want 6", event.Family)
	}
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonIPv6, 1, cgroupID)
}

func TestLinuxEngineRejectsUnsupportedProtocolBeforeNodeAndSelfBypass(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	set := compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Egress"}, nil, nil,
		[]netip.Addr{netip.MustParseAddr("127.0.0.1")}, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("apply unsupported-protocol policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	runICMPSendHelperInCgroup(t, cgroup, "127.0.0.1")
	event := readFlowEvent(t, reader, 0, flow.ProtocolICMP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonUnsupported, 1, cgroupID)
}

func TestLinuxEngineRejectsUnsupportedProtocolOnIngress(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	port := uint16(reserveUDPPort(t))
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	set := compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Ingress"}, nil, nil,
		[]netip.Addr{netip.MustParseAddr("127.0.0.1")}, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("apply ingress unsupported-protocol policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	if runRawIPv4IngressHelperInCgroup(t, cgroup, port, "unsupported") {
		t.Fatal("isolated ingress raw socket received unsupported traffic")
	}
	event := readFlowEvent(t, reader, 0, flow.ProtocolICMP, flow.DirectionIngress, 2*time.Second)
	if event.Family != 4 {
		t.Fatalf("unsupported ingress event family = %d, want 4", event.Family)
	}
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonUnsupported, 1, cgroupID)
}

func TestLinuxEngineRejectsIPv4FragmentsForIsolatedSubject(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, 80), Owners: owners}); err != nil {
		t.Fatalf("apply IPv4-only policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	runRawIPv4SendHelperInCgroup(t, cgroup, "fragment")
	snapshot, err := engine.MetricsSnapshot(context.Background())
	if err != nil {
		t.Fatalf("read fragment decision counters: %v", err)
	}
	var fragmentDecisionFound bool
	for _, decision := range snapshot.Decisions {
		if decision.Action != "blocked" || decision.Direction != "egress" || decision.Reason != "fragment" {
			continue
		}
		fragmentDecisionFound = true
		t.Logf("fragment decision counter=%d; event drops=%+v", decision.Count, snapshot.EventDrops)
		if decision.Count == 0 {
			t.Fatal("fragment packet produced no blocked fragment decision")
		}
		break
	}
	if !fragmentDecisionFound {
		t.Fatal("fragment decision counter label is unavailable")
	}
	event := readFlowEvent(t, reader, 0, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	if event.Family != 4 {
		t.Fatalf("fragment event family = %d, want 4", event.Family)
	}
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonFragment, 1, cgroupID)
}

func TestLinuxEngineRejectsMalformedIPv4ForIsolatedSubject(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, 80), Owners: owners}); err != nil {
		t.Fatalf("apply IPv4-only policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	runRawIPv4SendHelperInCgroup(t, cgroup, "malformed")
	event := readFlowEvent(t, reader, 0, 0, flow.DirectionEgress, 2*time.Second)
	if event.Family != 0 || event.Protocol != 0 {
		t.Fatalf("malformed event retained packet metadata: family=%d protocol=%d", event.Family, event.Protocol)
	}
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonMalformed, 1, cgroupID)
}

func TestLinuxEngineFlowEventRateLimitPersistsAcrossPolicyEpochs(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	listener := listenEngineTestUDP(t)
	port := uint16(listener.LocalAddr().(*net.UDPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	set := engineTestPolicySet(t, cgroupID, port)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("apply initial policy: %v", err)
	}

	possibleCPUs, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatalf("read possible CPU count: %v", err)
	}
	now, err := monotonicNowNS()
	if err != nil {
		t.Fatalf("read monotonic clock: %v", err)
	}
	limiters := make([]bpfEventLimiterValue, possibleCPUs)
	for i := range limiters {
		limiters[i] = bpfEventLimiterValue{WindowStartNS: now, Emitted: 100}
	}
	zero := uint32(0)
	if err := engine.store.maps["event_limiter"].Update(&zero, limiters, ebpf.UpdateAny); err != nil {
		t.Fatalf("prime flow event limiter: %v", err)
	}

	changed := set
	changed.NodeIPs = append(slices.Clone(set.NodeIPs), netip.MustParseAddr("192.0.2.99"))
	if _, err := engine.Apply(context.Background(), Candidate{Policy: changed, Owners: owners}); err != nil {
		t.Fatalf("apply second policy epoch: %v", err)
	}
	var persisted []bpfEventLimiterValue
	if err := engine.store.maps["event_limiter"].Lookup(&zero, &persisted); err != nil {
		t.Fatalf("read flow event limiter after policy update: %v", err)
	}
	if len(persisted) != len(limiters) {
		t.Fatalf("flow event limiter CPU count = %d, want %d", len(persisted), len(limiters))
	}
	for i := range persisted {
		if persisted[i].WindowStartNS != now || persisted[i].Emitted != 100 {
			t.Fatalf("flow event limiter CPU %d changed across policy update: %+v", i, persisted[i])
		}
	}

	now, err = monotonicNowNS()
	if err != nil {
		t.Fatalf("refresh monotonic clock: %v", err)
	}
	for i := range limiters {
		limiters[i].WindowStartNS = now
	}
	if err := engine.store.maps["event_limiter"].Update(&zero, limiters, ebpf.UpdateAny); err != nil {
		t.Fatalf("refresh flow event limiter window: %v", err)
	}
	runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", port))
	assertEngineUDPDelivery(t, listener, true)
	assertEngineEventDropCountAtLeast(t, engine.store.maps["event_drops"], 0, 1)
	assertEngineEpochEventDropCountAtLeast(t, engine.store.maps["event_drop_epoch_counts"], 2, 0, 1)
}

func TestLinuxEngineAllowsReplyTrafficWithinPolicyEpoch(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	server := listenEngineTestUDP(t)
	serverPort := uint16(server.LocalAddr().(*net.UDPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineReplyPolicySet(t, cgroupID, serverPort), Owners: owners}); err != nil {
		t.Fatalf("apply request policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	child, statusReader := startUDPRequestReplyHelper(t, cgroup, fmt.Sprintf("127.0.0.1:%d", serverPort), true)
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		_ = statusReader.Close()
	}()
	event := readFlowEvent(t, reader, serverPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)

	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set server read deadline: %v", err)
	}
	_, client, err := server.ReadFromUDP(make([]byte, 16))
	if err != nil {
		t.Fatalf("receive UDP request: %v", err)
	}
	stateKey, originalExpiry := engineConnectionStateForPorts(t, engine, cgroupID, flow.DirectionIngress, serverPort, uint16(client.Port))
	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineReplyPolicySet(t, cgroupID, serverPort), Owners: owners}); err != nil {
		t.Fatalf("reapply unchanged request policy: %v", err)
	}
	if engine.active.PolicyEpoch != 1 {
		t.Fatalf("unchanged policy invalidated UDP replies: epoch %d", engine.active.PolicyEpoch)
	}
	if _, err := server.WriteToUDP([]byte("reply"), client); err != nil {
		t.Fatalf("send UDP reply: %v", err)
	}
	event = readFlowEvent(t, reader, uint16(client.Port), flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonConnection, 1, cgroupID)
	if _, got := engineConnectionStateForPorts(t, engine, cgroupID, flow.DirectionIngress, serverPort, uint16(client.Port)); got != originalExpiry {
		t.Fatalf("fresh connection expiry changed from %d to %d", originalExpiry, got)
	}
	if got := readEngineReplyResult(t, statusReader); got != 's' {
		t.Fatalf("helper did not send the established-flow request: status %q", got)
	}
	event = readFlowEvent(t, reader, serverPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonConnection, 1, cgroupID)
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set second server read deadline: %v", err)
	}
	_, secondClient, err := server.ReadFromUDP(make([]byte, 16))
	if err != nil {
		t.Fatalf("receive established-flow request: %v", err)
	}
	if secondClient.Port != client.Port || !secondClient.IP.Equal(client.IP) {
		t.Fatalf("established-flow tuple changed from %s to %s", client, secondClient)
	}
	if _, err := server.WriteToUDP([]byte("reply2"), secondClient); err != nil {
		t.Fatalf("send established-flow reply: %v", err)
	}
	event = readFlowEvent(t, reader, uint16(client.Port), flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonConnection, 1, cgroupID)
	if got := readEngineReplyResult(t, statusReader); got != '2' {
		t.Fatalf("helper did not receive second allowed reply: status %q", got)
	}
	if err := child.Wait(); err != nil {
		t.Fatalf("reply helper failed: %v", err)
	}
	_ = statusReader.Close()

	// A connection due for its periodic expiry refresh must update the shared
	// entry before accepting the reply; the fresh entry above skips writes.
	child2, statusReader2 := startUDPRequestReplyHelper(t, cgroup, fmt.Sprintf("127.0.0.1:%d", serverPort), false)
	defer func() {
		if child2.ProcessState == nil {
			_ = child2.Process.Kill()
			_ = child2.Wait()
		}
		_ = statusReader2.Close()
	}()
	event = readFlowEvent(t, reader, serverPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set second server read deadline: %v", err)
	}
	_, client, err = server.ReadFromUDP(make([]byte, 16))
	if err != nil {
		t.Fatalf("receive second UDP request: %v", err)
	}
	stateKey, _ = engineConnectionStateForPorts(t, engine, cgroupID, flow.DirectionIngress, serverPort, uint16(client.Port))
	now, err := monotonicNowNS()
	if err != nil {
		t.Fatalf("read monotonic clock before expiry refresh: %v", err)
	}
	nearRefresh := now + uint64(30*time.Second-time.Second-time.Second/2)
	aged := bpfConnectionValue{ExpiresAtNS: nearRefresh}
	if err := engine.store.maps["conn_state"].Update(&stateKey, &aged, ebpf.UpdateAny); err != nil {
		t.Fatalf("age connection state toward expiry: %v", err)
	}
	if _, err := server.WriteToUDP([]byte("reply"), client); err != nil {
		t.Fatalf("send second UDP reply: %v", err)
	}
	event = readFlowEvent(t, reader, uint16(client.Port), flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonConnection, 1, cgroupID)
	_, refreshedExpiry := engineConnectionStateForPorts(t, engine, cgroupID, flow.DirectionIngress, serverPort, uint16(client.Port))
	now, err = monotonicNowNS()
	if err != nil {
		t.Fatalf("read monotonic clock after expiry refresh: %v", err)
	}
	if refreshedExpiry <= now+uint64(20*time.Second) {
		t.Fatalf("near-expiry connection was not refreshed: expiry=%d now=%d", refreshedExpiry, now)
	}
	if got := readEngineReplyResult(t, statusReader2); got != '1' {
		t.Fatalf("second helper did not receive allowed reply: status %q", got)
	}
	if err := child2.Wait(); err != nil {
		t.Fatalf("second reply helper failed: %v", err)
	}
}

func TestLinuxEngineAllowsTCPReplyTrafficWithoutReverseRule(t *testing.T) {
	requireLinuxEBPFRoot(t)
	t.Run("exact port", func(t *testing.T) { testLinuxEngineAllowsTCPReplyTraffic(t, 0) })
	t.Run("port range", func(t *testing.T) { testLinuxEngineAllowsTCPReplyTraffic(t, 1) })
}

func testLinuxEngineAllowsTCPReplyTraffic(t *testing.T, wildcardBits uint8) {
	t.Helper()
	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	server := listenEngineTestTCP(t)
	serverPort := uint16(server.Addr().(*net.TCPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	set := engineTCPReplyPolicySet(t, cgroupID, serverPort)
	set.Rules[0].Port &^= (1 << wildcardBits) - 1
	set.Rules[0].PortWildcardBits = wildcardBits
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("apply TCP request policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	child, statusReader := startTCPRequestReplyHelper(t, cgroup, fmt.Sprintf("127.0.0.1:%d", serverPort))
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		_ = statusReader.Close()
	}()
	event := readFlowEvent(t, reader, serverPort, flow.ProtocolTCP, flow.DirectionEgress, 3*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)

	if err := server.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set TCP server deadline: %v", err)
	}
	connection, err := server.AcceptTCP()
	if err != nil {
		t.Fatalf("accept TCP request: %v", err)
	}
	defer connection.Close()
	request := make([]byte, len("request"))
	if _, err := io.ReadFull(connection, request); err != nil {
		t.Fatalf("read TCP request: %v", err)
	}
	if string(request) != "request" {
		t.Fatalf("TCP request = %q, want request", request)
	}
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("reapply unchanged TCP policy: %v", err)
	}
	if engine.active.PolicyEpoch != 1 {
		t.Fatalf("unchanged policy invalidated TCP replies: epoch %d", engine.active.PolicyEpoch)
	}
	if _, err := connection.Write([]byte("reply!")); err != nil {
		t.Fatalf("write TCP reply: %v", err)
	}
	clientPort := uint16(connection.RemoteAddr().(*net.TCPAddr).Port)
	event = readFlowEvent(t, reader, clientPort, flow.ProtocolTCP, flow.DirectionIngress, 3*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonConnection, 1, cgroupID)
	if got := readEngineReplyResult(t, statusReader); got != '1' {
		t.Fatalf("TCP reply helper did not receive the response: status %q", got)
	}
	if err := child.Wait(); err != nil {
		t.Fatalf("TCP reply helper failed: %v", err)
	}
}

func TestLinuxEngineReplyStateExpiresAcrossReusedSlot(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	server := listenEngineTestUDP(t)
	serverPort := uint16(server.LocalAddr().(*net.UDPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	set := engineReplyPolicySet(t, cgroupID, serverPort)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("apply initial policy: %v", err)
	}
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	child, statusReader := startUDPRequestReplyHelper(t, cgroup, fmt.Sprintf("127.0.0.1:%d", serverPort), false)
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		_ = statusReader.Close()
	}()
	event := readFlowEvent(t, reader, serverPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)

	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 8)
	_, client, err := server.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("receive initial request: %v", err)
	}

	// Two complete updates cycle the active slot 1 -> 0 -> 1. The reply-state
	// entry remains physically present under epoch 1 but cannot match epoch 3.
	changed := set
	changed.NodeIPs = append(slices.Clone(set.NodeIPs), netip.MustParseAddr("192.0.2.99"))
	if _, err := engine.Apply(context.Background(), Candidate{Policy: changed, Owners: owners}); err != nil {
		t.Fatalf("apply epoch 2: %v", err)
	}
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: owners}); err != nil {
		t.Fatalf("apply epoch 3: %v", err)
	}
	if active := engine.engineCore.active; active != (activeConfiguration{Slot: 1, PolicyEpoch: 3}) {
		t.Fatalf("active config after slot reuse = %+v", active)
	}
	if !engineHasConnectionEpoch(engine, 1) {
		t.Fatal("expected old epoch-1 reply state to remain in the LRU map")
	}

	if _, err := server.WriteToUDP([]byte("reply"), client); err != nil {
		t.Fatalf("send delayed reply: %v", err)
	}
	reply := readFlowEvent(t, reader, uint16(client.Port), flow.ProtocolUDP, flow.DirectionIngress, 2*time.Second)
	assertEngineDecision(t, reply, flow.ActionBlocked, flow.ReasonDefaultDeny, 3, cgroupID)
	if got := readEngineReplyResult(t, statusReader); got != '0' {
		t.Fatalf("helper received stale reply after slot reuse: status %q", got)
	}
	if err := child.Wait(); err != nil {
		t.Fatalf("reply helper failed: %v", err)
	}
}

func TestLinuxEngineConcurrentTrafficSeesCompletePolicyEpoch(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	listenerA := listenEngineTestUDP(t)
	listenerB := listenEngineTestUDP(t)
	portA := uint16(listenerA.LocalAddr().(*net.UDPAddr).Port)
	portB := uint16(listenerB.LocalAddr().(*net.UDPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	policyA := engineTestPolicySet(t, cgroupID, portA)
	policyB := engineTestPolicySet(t, cgroupID, portB)
	// Leave at least one minimum-sized batch after the first full batch.
	// The filler peer keeps these rules from affecting the loopback traffic.
	fillerPeer := netip.MustParsePrefix("203.0.113.0/24")
	for i := range policyRuleBatchSize + policyRuleBatchMin {
		rule := policyA.Rules[0]
		rule.Peer = fillerPeer
		rule.Port = 10000 + uint16(i)
		policyA.Rules = append(policyA.Rules, rule)
		policyB.Rules = append(policyB.Rules, rule)
	}
	if _, err := engine.Apply(context.Background(), Candidate{Policy: policyA, Owners: owners}); err != nil {
		t.Fatalf("apply initial policy: %v", err)
	}
	assertEngineRuleSnapshot(t, engine, policyA)
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	events := make(chan engineFlipObservation, 10_000)
	readerErrors := make(chan error, 1)
	go func() {
		defer close(events)
		for {
			record, err := reader.Read()
			if err != nil {
				if !errors.Is(err, ringbuf.ErrClosed) {
					readerErrors <- err
				}
				return
			}
			observation, ok := parseEngineFlipObservation(record.RawSample)
			if !ok {
				continue
			}
			select {
			case events <- observation:
			default:
			}
		}
	}()
	loopHelper := startUDPLoopHelper(t, cgroup, []string{
		fmt.Sprintf("127.0.0.1:%d", portA),
		fmt.Sprintf("127.0.0.1:%d", portB),
	}, 0)

	// Keep packets flowing while alternating two complete rule sets. Each event
	// carries the epoch selected by the same map-of-maps lookup as the slot, so
	// its result must match exactly one committed snapshot.
	for update := range 10 {
		time.Sleep(30 * time.Millisecond)
		candidate := policyA
		if update%2 == 0 {
			candidate = policyB
		}
		if _, err := engine.Apply(context.Background(), Candidate{Policy: candidate, Owners: owners}); err != nil {
			t.Fatalf("apply concurrent candidate %d: %v", update+2, err)
		}
		assertEngineRuleSnapshot(t, engine, candidate)
	}
	time.Sleep(30 * time.Millisecond)

	if loopHelper.ProcessState == nil {
		_ = loopHelper.Process.Kill()
		_ = loopHelper.Wait()
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("close flow event reader: %v", err)
	}
	observedActions := map[uint16]map[uint8]int{
		portA: {},
		portB: {},
	}
	for event := range events {
		if event.Direction != flow.DirectionEgress || event.SchemaVersion != 1 {
			t.Fatalf("unexpected concurrent decision event: %+v", event)
		}
		if event.PolicyEpoch == 0 || event.PolicyEpoch > 11 {
			t.Fatalf("event reported uncommitted policy epoch %d", event.PolicyEpoch)
		}
		var wantAction uint8
		switch event.DestPort {
		case portA:
			if event.PolicyEpoch%2 == 1 {
				wantAction = flow.ActionAllowed
			} else {
				wantAction = flow.ActionBlocked
			}
		case portB:
			if event.PolicyEpoch%2 == 0 {
				wantAction = flow.ActionAllowed
			} else {
				wantAction = flow.ActionBlocked
			}
		default:
			t.Fatalf("unexpected destination port in event: %+v", event)
		}
		if event.Action != wantAction {
			t.Fatalf("event mixed policy slot and epoch: %+v, want action %d", event, wantAction)
		}
		if wantAction == flow.ActionAllowed {
			if event.Reason != flow.ReasonRule && event.Reason != flow.ReasonConnection {
				t.Fatalf("allowed event has unexpected reason for its policy epoch: %+v", event)
			}
		} else if event.Reason != flow.ReasonDefaultDeny {
			t.Fatalf("blocked event has unexpected reason for its policy epoch: %+v", event)
		}
		observedActions[event.DestPort][event.Action]++
	}
	for _, port := range []uint16{portA, portB} {
		if observedActions[port][flow.ActionAllowed] == 0 || observedActions[port][flow.ActionBlocked] == 0 {
			t.Fatalf("did not observe both decisions for port %d during policy updates: %v", port, observedActions[port])
		}
	}
	select {
	case err := <-readerErrors:
		t.Fatalf("read flow events during policy updates: %v", err)
	default:
	}
}

func assertEngineRuleSnapshot(t *testing.T, engine *LinuxEngine, set policy.PolicySet) {
	t.Helper()
	active := engine.active
	expected := make(map[policyRuleKey]struct{}, len(set.Rules))
	for _, rule := range set.Rules {
		key, err := encodePolicyRuleKey(active.Slot, rule)
		if err != nil {
			t.Fatal(err)
		}
		expected[key] = struct{}{}
	}

	iter := engine.store.maps["policy_rules"].Iterate()
	var key policyRuleKey
	var value uint8
	for iter.Next(&key, &value) {
		if _, ok := expected[key]; !ok || value != 1 {
			t.Fatalf("epoch %d slot %d: unexpected policy_rules entry %+v = %d", active.PolicyEpoch, active.Slot, key, value)
		}
		delete(expected, key)
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iterate policy_rules: %v", err)
	}
	if len(expected) != 0 {
		t.Fatalf("epoch %d slot %d: policy_rules is missing %d rules", active.PolicyEpoch, active.Slot, len(expected))
	}
}

type engineFlipObservation struct {
	PolicyEpoch   uint64
	DestPort      uint16
	Direction     uint8
	Action        uint8
	Reason        uint8
	SchemaVersion uint8
}

func parseEngineFlipObservation(data []byte) (engineFlipObservation, bool) {
	if len(data) != 72 || data[65] != 1 {
		return engineFlipObservation{}, false
	}
	return engineFlipObservation{
		PolicyEpoch:   binary.LittleEndian.Uint64(data[8:16]),
		DestPort:      binary.LittleEndian.Uint16(data[58:60]),
		Direction:     data[61],
		Action:        data[62],
		Reason:        data[63],
		SchemaVersion: data[65],
	}, true
}

func TestLinuxEngineRealCandidateAttachFailurePreservesActivePolicy(t *testing.T) {
	requireLinuxEBPFRoot(t)

	parent := createTestCgroup(t)
	activeCgroup := createSubCgroup(t, parent, "active")
	activeID := mustCgroupID(t, activeCgroup)
	activeListener := listenEngineTestUDP(t)
	candidateListener := listenEngineTestUDP(t)
	activePort := uint16(activeListener.LocalAddr().(*net.UDPAddr).Port)
	candidatePort := uint16(candidateListener.LocalAddr().(*net.UDPAddr).Port)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, activeCgroup)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, activeID, activePort), Owners: owners}); err != nil {
		t.Fatalf("apply active policy: %v", err)
	}
	// This cgroup becomes runnable after the active policy is installed. It has
	// no link until a subsequent candidate successfully includes it.
	candidateCgroup := createSubCgroup(t, parent, "candidate")
	candidateID := mustCgroupID(t, candidateCgroup)
	owners = cgroupOwners(t, activeCgroup, candidateCgroup)
	reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
	if err != nil {
		t.Fatalf("create flow event reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	injectedErr := errors.New("injected candidate link failure")
	workingLinker := engine.engineCore.linker
	engine.engineCore.linker = failingEngineSubjectLinker{cgroupID: candidateID, err: injectedErr}
	candidate := compileEngineTestPolicySet(t, []uint64{activeID, candidateID}, []string{"Egress"}, []uint16{candidatePort}, nil, nil, nil)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: candidate, Owners: owners}); !errors.Is(err, injectedErr) {
		t.Fatalf("candidate apply error = %v, want injected link failure", err)
	}
	if got, want := engine.engineCore.active, (activeConfiguration{Slot: 1, PolicyEpoch: 1}); got != want {
		t.Fatalf("active configuration after failure = %+v, want %+v", got, want)
	}
	if engine.store.slotCounts[0] != (slotMapCounts{}) {
		t.Fatalf("failed candidate slot was not cleared: %+v", engine.store.slotCounts[0])
	}
	assertEngineSlotEmpty(t, engine, 0)
	if _, linked := engine.links[candidateID]; linked {
		t.Fatal("failed candidate unexpectedly classified the new cgroup")
	}

	runUDPSendHelperInCgroup(t, activeCgroup, fmt.Sprintf("127.0.0.1:%d", activePort))
	event := readFlowEvent(t, reader, activePort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, activeID)
	assertEngineUDPDelivery(t, activeListener, true)

	runUDPSendHelperInCgroup(t, activeCgroup, fmt.Sprintf("127.0.0.1:%d", candidatePort))
	event = readFlowEvent(t, reader, candidatePort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 1, activeID)
	assertEngineUDPDelivery(t, candidateListener, false)

	// An unobserved replacement cgroup is fail-open during the failed update.
	// Measure from its first allowed packet to the first blocked packet after a
	// controlled retry. This is not a watcher or Kubernetes restart latency.
	gapStart := time.Now()
	runUDPSendHelperInCgroup(t, candidateCgroup, fmt.Sprintf("127.0.0.1:%d", activePort))
	assertEngineUDPDelivery(t, activeListener, true)
	engine.engineCore.linker = workingLinker
	if _, err := engine.Apply(context.Background(), Candidate{Policy: candidate, Owners: owners}); err != nil {
		t.Fatalf("retry candidate policy after link failure: %v", err)
	}
	if _, linked := engine.links[candidateID]; !linked {
		t.Fatal("successful retry did not classify the new cgroup")
	}
	runUDPSendHelperInCgroup(t, candidateCgroup, fmt.Sprintf("127.0.0.1:%d", activePort))
	event = readFlowEvent(t, reader, activePort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
	gap := time.Since(gapStart)
	assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 2, candidateID)
	assertEngineUDPDelivery(t, activeListener, false)
	t.Logf("unobserved_replacement_probe_to_retry_ms=%.3f; scope=real cgroup and UDP packets, injected candidate-link failure followed by controlled retry", float64(gap)/float64(time.Millisecond))
}

func TestLinuxEngineKernelMapWriteFailurePreservesActivePackets(t *testing.T) {
	requireLinuxEBPFRoot(t)

	for _, tc := range []struct {
		name    string
		mapName string
	}{
		{name: "candidate population", mapName: "subject_state"},
		{name: "configuration flip", mapName: "active_config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cgroup := createTestCgroup(t)
			cgroupID := mustCgroupID(t, cgroup)
			oldListener := listenEngineTestUDP(t)
			newListener := listenEngineTestUDP(t)
			oldPort := uint16(oldListener.LocalAddr().(*net.UDPAddr).Port)
			newPort := uint16(newListener.LocalAddr().(*net.UDPAddr).Port)
			engine := newLinuxEngineForTest(t)
			owners := cgroupOwners(t, cgroup)
			if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, oldPort), Owners: owners}); err != nil {
				t.Fatalf("apply active policy: %v", err)
			}
			reader, err := ringbuf.NewReader(engine.store.maps[engineFlowEventsPinName])
			if err != nil {
				t.Fatalf("create flow event reader: %v", err)
			}
			t.Cleanup(func() { _ = reader.Close() })

			// Freeze a real kernel map so the next update fails at the intended
			// syscall, rather than at a fake-store boundary.
			if err := engine.store.maps[tc.mapName].Freeze(); err != nil {
				t.Fatalf("freeze %s map: %v", tc.mapName, err)
			}
			got, err := engine.Apply(t.Context(), Candidate{Policy: engineTestPolicySet(t, cgroupID, newPort), Owners: owners})
			if !errors.Is(err, unix.EPERM) || got.Disposition != NotCommitted || got.Epoch != 1 {
				t.Fatalf("candidate map write = %+v, %v, want unpublished EPERM from frozen %s map", got, err, tc.mapName)
			}
			if got, want := engine.active, (activeConfiguration{Slot: 1, PolicyEpoch: 1}); got != want {
				t.Fatalf("active configuration after failed map write = %+v, want %+v", got, want)
			}
			assertEngineSlotEmpty(t, engine, 0)

			runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", oldPort))
			event := readFlowEvent(t, reader, oldPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
			assertEngineDecision(t, event, flow.ActionAllowed, flow.ReasonRule, 1, cgroupID)
			assertEngineUDPDelivery(t, oldListener, true)

			runUDPSendHelperInCgroup(t, cgroup, fmt.Sprintf("127.0.0.1:%d", newPort))
			event = readFlowEvent(t, reader, newPort, flow.ProtocolUDP, flow.DirectionEgress, 2*time.Second)
			assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 1, cgroupID)
			assertEngineUDPDelivery(t, newListener, false)
		})
	}
}

func TestHashMapBatchCleanupPreservesOtherSlot(t *testing.T) {
	requireLinuxEBPFRoot(t)
	const subjects = policyRuleBatchSize + 3
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 1, MaxEntries: 2 * subjects})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	for id := uint64(1); id <= subjects; id++ {
		for slot := range uint32(2) {
			key := subjectStateKey{CgroupID: id, Slot: slot}
			if err := m.Put(key, uint8(1)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := clearSlotMap[uint8](m, "workload_class", 2*subjects, func(key subjectStateKey) bool { return key.Slot == 0 }); err != nil {
		t.Fatal(err)
	}
	for id := uint64(1); id <= subjects; id++ {
		var value uint8
		if err := m.Lookup(subjectStateKey{CgroupID: id}, &value); !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatalf("retired cgroup %d lookup returned %v", id, err)
		}
		if err := m.Lookup(subjectStateKey{CgroupID: id, Slot: 1}, &value); err != nil || value != 1 {
			t.Fatalf("active cgroup %d value=%d error=%v", id, value, err)
		}
	}
}

func TestLinuxEngineRollsBackPartialRuleBatch(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	engine := newLinuxEngineForTest(t)
	owners := cgroupOwners(t, cgroup)
	ctx := t.Context()
	initial := engineTestPolicySet(t, cgroupID, 40000)
	if _, err := engine.Apply(ctx, Candidate{Policy: initial, Owners: owners}); err != nil {
		t.Fatal(err)
	}

	ports := make([]uint16, policyRuleBatchMin+1)
	for i := range ports {
		ports[i] = 41000 + uint16(i)
	}
	candidate := compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Egress"}, ports, nil, nil, nil)
	candidateKey, err := encodePolicyRuleKey(0, candidate.Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	activeKey, err := encodePolicyRuleKey(1, initial.Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	rules := engine.store.maps["policy_rules"]
	var sawPartialWrite bool
	engine.store.checkpoint = func(name string) {
		if name != "slot-subjects-cleared" {
			return
		}
		// The rollback has cleared subjects and is about to clear rules.
		var value uint8
		if err := rules.Lookup(&candidateKey, &value); err == nil && value == 1 {
			sawPartialWrite = true
		}
	}
	engine.engineCore.store = invalidRuleBatchStore{engine.store}
	_, err = engine.Apply(ctx, Candidate{Policy: candidate, Owners: owners})
	engine.engineCore.store = engine.store
	engine.store.checkpoint = nil
	if !errors.Is(err, unix.EINVAL) || !sawPartialWrite {
		t.Fatalf("partial rule write observed = %t, apply error = %v", sawPartialWrite, err)
	}
	t.Logf("population error: %v", err)
	if engine.active != (activeConfiguration{Slot: 1, PolicyEpoch: 1}) || engine.pendingCleanup != nil {
		t.Fatalf("after failure: active = %+v, pending cleanup = %v", engine.active, engine.pendingCleanup)
	}
	if engine.store.slotCounts[0] != (slotMapCounts{}) {
		t.Fatalf("failed candidate still accounted for: %+v", engine.store.slotCounts[0])
	}
	assertEngineSlotEmpty(t, engine, 0)
	var value uint8
	if err := rules.Lookup(&activeKey, &value); err != nil || value != 1 {
		t.Fatalf("committed rule after failure: value=%d, err=%v", value, err)
	}
	if _, err := engine.Apply(ctx, Candidate{Policy: candidate, Owners: owners}); err != nil {
		t.Fatalf("retry valid candidate: %v", err)
	}
	if engine.active != (activeConfiguration{Slot: 0, PolicyEpoch: 2}) || engine.pendingCleanup != nil {
		t.Fatalf("after retry: active = %+v, pending cleanup = %v", engine.active, engine.pendingCleanup)
	}
	assertEngineSlotEmpty(t, engine, 1)
	if err := rules.Lookup(&candidateKey, &value); err != nil || value != 1 {
		t.Fatalf("committed rule after retry: value=%d, err=%v", value, err)
	}
}

type invalidRuleBatchStore struct{ *linuxEngineStore }

func (s invalidRuleBatchStore) PopulateSlot(ctx context.Context, slot uint32, encoded encodedPolicySet, owners map[uint64]WorkloadIdentity) error {
	encoded.Rules = slices.Clone(encoded.Rules)
	// Model a kernel rejection after the earlier keys in this batch were written.
	encoded.Rules[len(encoded.Rules)-1].PrefixLength = ^uint32(0)
	return s.linuxEngineStore.PopulateSlot(ctx, slot, encoded, owners)
}

func TestLinuxEngineRetiredSlotQuiescenceIgnoresCurrentTraffic(t *testing.T) {
	requireLinuxEBPFRoot(t)

	engine := newLinuxEngineForTest(t)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: policy.PolicySet{NodeIPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}); err != nil {
		t.Fatalf("activate slot 1: %v", err)
	}
	counterMap := engine.store.maps["in_flight"]
	possibleCPUs, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatalf("read possible CPU count: %v", err)
	}
	busy := make([]uint64, possibleCPUs)
	busy[0] = 1
	currentSlot := uint32(1)
	retiredSlot := uint32(0)
	if err := counterMap.Put(&currentSlot, busy); err != nil {
		t.Fatalf("mark current slot busy: %v", err)
	}
	if err := engine.store.WaitQuiescent(context.Background(), retiredSlot); err != nil {
		t.Fatalf("retired slot must not wait for current traffic: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := engine.store.WaitQuiescent(ctx, currentSlot); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("busy current slot wait = %v, want context deadline", err)
	}
}

func TestLinuxEngineRepeatedApplyCloseReleasesOwnedResources(t *testing.T) {
	requireLinuxEBPFRoot(t)

	cgroup := createTestCgroup(t)
	cgroupID := mustCgroupID(t, cgroup)
	for cycle := range 3 {
		engine := newLinuxEngineForTest(t)
		owners := cgroupOwners(t, cgroup)
		stableMaps := snapshotEngineMaps(t, engine)
		for update := range 6 {
			port := uint16(10_000 + cycle*10 + update)
			if _, err := engine.Apply(context.Background(), Candidate{Policy: engineTestPolicySet(t, cgroupID, port), Owners: owners}); err != nil {
				t.Fatalf("cycle %d apply %d: %v", cycle, update, err)
			}
			assertEngineMapsStable(t, engine, stableMaps)
			assertEngineSlotEmpty(t, engine, 1-engine.engineCore.active.Slot)
		}
		if err := engine.Close(); err != nil {
			t.Fatalf("cycle %d close: %v", cycle, err)
		}
		if len(engine.links) != 0 || len(engine.orphanLinks) != 0 || engine.store.collection != nil || engine.store.activeConfigMap != nil {
			t.Fatalf("cycle %d retained engine resources: links=%d orphans=%d collection=%v active_config=%v",
				cycle, len(engine.links), len(engine.orphanLinks), engine.store.collection != nil, engine.store.activeConfigMap != nil)
		}
		for _, pin := range []string{engine.store.flowEventsPin, engine.store.agentStatusPin} {
			if _, err := os.Lstat(pin); err != nil {
				t.Fatalf("cycle %d lost persistent engine pin %q: %v", cycle, pin, err)
			}
		}
		if err := RemoveEnforcement(context.Background(), filepath.Dir(engine.store.pinDirectoryPath)); err != nil {
			t.Fatalf("cycle %d explicit cleanup: %v", cycle, err)
		}
	}
}

func requireLinuxEBPFRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("integration test only runs on Linux")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root privileges; re-run with sudo or CAP_BPF + CAP_NET_ADMIN")
	}
}

func TestCgroupUDPRequestReplyHelper(t *testing.T) {
	if os.Getenv("ZTAP_CGROUP_REPLY_HELPER") != "1" {
		t.Skip("helper")
	}
	addr := os.Getenv("ZTAP_UDP_ADDR")
	if addr == "" {
		t.Fatal("ZTAP_UDP_ADDR not set")
	}
	start := os.NewFile(uintptr(3), "start")
	status := os.NewFile(uintptr(4), "status")
	if start == nil || status == nil {
		t.Fatal("helper pipes are missing")
	}
	defer start.Close()
	defer status.Close()
	if _, err := io.ReadFull(start, make([]byte, 1)); err != nil {
		t.Fatalf("start signal: %v", err)
	}
	conn, err := net.DialTimeout("udp4", addr, time.Second)
	if err != nil {
		t.Fatalf("dial UDP server: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("request")); err != nil {
		t.Fatalf("send UDP request: %v", err)
	}
	if _, err := status.Write([]byte{'r'}); err != nil {
		t.Fatalf("signal request sent: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, err = conn.Read(make([]byte, 16))
	if err == nil {
		if os.Getenv("ZTAP_UDP_REPEAT_REQUEST") == "true" {
			if _, err := conn.Write([]byte("second")); err != nil {
				t.Fatalf("send established-flow UDP request: %v", err)
			}
			if _, err := status.Write([]byte{'s'}); err != nil {
				t.Fatalf("signal established-flow request sent: %v", err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
			if _, err := conn.Read(make([]byte, 16)); err != nil {
				_, _ = status.Write([]byte{'0'})
				t.Fatalf("read established-flow UDP reply: %v", err)
			}
			if _, err := status.Write([]byte{'2'}); err != nil {
				t.Fatalf("signal established-flow reply received: %v", err)
			}
			return
		}
		_, _ = status.Write([]byte{'1'})
		return
	}
	var networkErr net.Error
	if !errors.As(err, &networkErr) || !networkErr.Timeout() {
		t.Fatalf("read UDP reply: %v", err)
	}
	if _, err := status.Write([]byte{'0'}); err != nil {
		t.Fatalf("signal reply timeout: %v", err)
	}
}

func TestCgroupTCPRequestReplyHelper(t *testing.T) {
	if os.Getenv("ZTAP_CGROUP_TCP_REPLY_HELPER") != "1" {
		t.Skip("helper")
	}
	addr := os.Getenv("ZTAP_TCP_ADDR")
	if addr == "" {
		t.Fatal("ZTAP_TCP_ADDR not set")
	}
	start := os.NewFile(uintptr(3), "start")
	status := os.NewFile(uintptr(4), "status")
	if start == nil || status == nil {
		t.Fatal("helper pipes are missing")
	}
	defer start.Close()
	defer status.Close()
	if _, err := io.ReadFull(start, make([]byte, 1)); err != nil {
		t.Fatalf("wait for helper start: %v", err)
	}
	connection, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		_, _ = status.Write([]byte{'e'})
		t.Fatalf("dial TCP server: %v", err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte("request")); err != nil {
		t.Fatalf("send TCP request: %v", err)
	}
	if _, err := status.Write([]byte{'r'}); err != nil {
		t.Fatalf("signal TCP request sent: %v", err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(4 * time.Second))
	response := make([]byte, len("reply!"))
	if _, err := io.ReadFull(connection, response); err != nil {
		_, _ = status.Write([]byte{'0'})
		t.Fatalf("read TCP reply: %v", err)
	}
	if string(response) != "reply!" {
		t.Fatalf("TCP reply = %q, want reply!", response)
	}
	if _, err := status.Write([]byte{'1'}); err != nil {
		t.Fatalf("signal TCP reply received: %v", err)
	}
}

func TestCgroupUDPLoopHelper(t *testing.T) {
	if os.Getenv("ZTAP_CGROUP_LOOP_HELPER") != "1" {
		t.Skip("helper")
	}
	addresses := strings.Split(os.Getenv("ZTAP_UDP_ADDRS"), ",")
	if len(addresses) < 2 || addresses[0] == "" || addresses[1] == "" {
		t.Fatal("at least two UDP destinations are required")
	}
	packetsPerSecond := 0
	if value := os.Getenv("ZTAP_CGROUP_LOOP_PACKETS_PER_SECOND"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed <= 0 {
			t.Fatalf("invalid UDP loop packets-per-second value %q", value)
		}
		packetsPerSecond = parsed
	}
	start := os.NewFile(uintptr(3), "start")
	if start == nil {
		t.Fatal("helper start pipe is missing")
	}
	if _, err := io.ReadFull(start, make([]byte, 1)); err != nil {
		t.Fatalf("wait for helper start: %v", err)
	}
	_ = start.Close()

	connections := make([]net.Conn, 0, len(addresses))
	for _, address := range addresses {
		connection, err := net.DialTimeout("udp4", address, time.Second)
		if err != nil {
			t.Fatalf("dial UDP destination %q: %v", address, err)
		}
		connections = append(connections, connection)
	}
	defer func() {
		for _, connection := range connections {
			_ = connection.Close()
		}
	}()
	if packetsPerSecond > 0 {
		interval := time.Second / time.Duration(packetsPerSecond)
		if interval <= 0 {
			t.Fatalf("UDP loop interval is not positive for %d packets/second", packetsPerSecond)
		}
		// Ticker drops ticks when this process is descheduled. Pace against
		// absolute deadlines so short scheduling delays do not silently
		// reduce the number of decisions in the measured interval.
		next := time.Now()
		connectionIndex := 0
		for {
			next = next.Add(interval)
			if wait := time.Until(next); wait > 0 {
				time.Sleep(wait)
			}
			_, _ = connections[connectionIndex].Write([]byte("flip"))
			connectionIndex = (connectionIndex + 1) % len(connections)
		}
	}
	for {
		for _, connection := range connections {
			_, _ = connection.Write([]byte("flip"))
		}
		time.Sleep(time.Millisecond)
	}
}

// Direct engine fixtures use real filesystem identities with synthetic
// runtime IDs. Keep live owners in the snapshot even after policy deletion.
func testCgroupOwner(t *testing.T, path string) WorkloadIdentity {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	relative, err := filepath.Rel("/sys/fs/cgroup", path)
	if err != nil {
		t.Fatal(err)
	}
	return WorkloadIdentity{CgroupID: st.Ino, Device: uint64(st.Dev), Path: relative,
		PodUID: "11111111-2222-3333-4444-555555555555", ContainerID: fmt.Sprintf("%064x", st.Ino)}
}

func cgroupOwners(t *testing.T, paths ...string) map[uint64]WorkloadIdentity {
	t.Helper()
	owners := make(map[uint64]WorkloadIdentity, len(paths))
	for _, path := range paths {
		owner := testCgroupOwner(t, path)
		owners[owner.CgroupID] = owner
	}
	return owners
}

func newLinuxEngineForTest(t *testing.T) *LinuxEngine {
	t.Helper()
	engine, err := NewLinuxEngine(context.Background(), LinuxEngineOptions{
		CgroupRoot: "/sys/fs/cgroup",
		BPFFSRoot:  createEngineTestBPFFSRoot(t),
		AgentEpoch: 42,
	})
	if err != nil {
		t.Fatalf("create Linux engine: %v", err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Errorf("close Linux engine: %v", err)
		}
	})
	return engine
}

func startUDPLoopHelper(t *testing.T, cgroup string, addresses []string, packetsPerSecond int) *exec.Cmd {
	t.Helper()
	startReader, startWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("create loop helper start pipe: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestCgroupUDPLoopHelper$")
	cmd.Env = append(os.Environ(), "ZTAP_CGROUP_LOOP_HELPER=1", "ZTAP_UDP_ADDRS="+strings.Join(addresses, ","))
	if packetsPerSecond > 0 {
		cmd.Env = append(cmd.Env, "ZTAP_CGROUP_LOOP_PACKETS_PER_SECOND="+strconv.Itoa(packetsPerSecond))
	}
	cmd.ExtraFiles = []*os.File{startReader}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = startReader.Close()
		_ = startWriter.Close()
		t.Fatalf("start UDP loop helper: %v", err)
	}
	_ = startReader.Close()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = startWriter.Close()
	})
	moveProcessToCgroup(t, cmd, cgroup)
	if _, err := startWriter.Write([]byte{'1'}); err != nil {
		t.Fatalf("release UDP loop helper: %v", err)
	}
	if err := startWriter.Close(); err != nil {
		t.Fatalf("close UDP loop helper start pipe: %v", err)
	}
	return cmd
}

func engineTestPolicySet(t *testing.T, cgroupID uint64, allowPort uint16) policy.PolicySet {
	t.Helper()
	return compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Egress"}, []uint16{allowPort}, nil, nil, nil)
}

func engineReplyPolicySet(t *testing.T, cgroupID uint64, serverPort uint16) policy.PolicySet {
	t.Helper()
	return compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Ingress", "Egress"}, []uint16{serverPort}, nil, nil, nil)
}

func engineTCPReplyPolicySet(t *testing.T, cgroupID uint64, serverPort uint16) policy.PolicySet {
	t.Helper()
	return compileEngineTestPolicySetWithProtocol(t, []uint64{cgroupID}, []string{"Ingress", "Egress"}, []uint16{serverPort}, nil, "TCP", nil, nil)
}

func engineIngressPolicySet(t *testing.T, cgroupID uint64, allowedPort uint16) policy.PolicySet {
	t.Helper()
	return compileEngineTestPolicySet(t, []uint64{cgroupID}, []string{"Ingress"}, nil, []uint16{allowedPort}, nil, nil)
}

func compileEngineTestPolicySet(
	t *testing.T,
	cgroupIDs []uint64,
	policyTypes []string,
	egressPorts []uint16,
	ingressPorts []uint16,
	nodeIPs []netip.Addr,
	selfIPs []netip.Addr,
) policy.PolicySet {
	return compileEngineTestPolicySetWithProtocol(t, cgroupIDs, policyTypes, egressPorts, ingressPorts, "UDP", nodeIPs, selfIPs)
}

func compileEngineTestPolicySetWithProtocol(
	t *testing.T,
	cgroupIDs []uint64,
	policyTypes []string,
	egressPorts []uint16,
	ingressPorts []uint16,
	protocol string,
	nodeIPs []netip.Addr,
	selfIPs []netip.Addr,
) policy.PolicySet {
	t.Helper()
	if nodeIPs == nil {
		nodeIPs = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	}
	if selfIPs == nil {
		selfIPs = make([]netip.Addr, len(cgroupIDs))
		for i := range cgroupIDs {
			selfIPs[i] = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 2)})
		}
	}
	if len(selfIPs) != len(cgroupIDs) {
		t.Fatalf("self IP count = %d, want one per cgroup (%d)", len(selfIPs), len(cgroupIDs))
	}

	var directions []networkingv1.PolicyType
	for _, v := range policyTypes {
		directions = append(directions, networkingv1.PolicyType(v))
	}
	native := policy.NativeNetworkPolicy{
		NetworkPolicy: &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "engine-test", Namespace: "default"},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "engine-test"}},
				PolicyTypes: directions,
			},
		}}
	if len(egressPorts) != 0 {
		rule := networkingv1.NetworkPolicyEgressRule{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "127.0.0.0/8"}}}}
		for _, port := range egressPorts {
			rule.Ports = append(rule.Ports, networkingv1.NetworkPolicyPort{Protocol: new(corev1.Protocol(protocol)), Port: new(intstr.FromInt(int(port)))})
		}
		native.Spec.Egress = append(native.Spec.Egress, rule)
	}
	if len(ingressPorts) != 0 {
		rule := networkingv1.NetworkPolicyIngressRule{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "127.0.0.0/8"}}}}
		for _, port := range ingressPorts {
			rule.Ports = append(rule.Ports, networkingv1.NetworkPolicyPort{Protocol: new(corev1.Protocol(protocol)), Port: new(intstr.FromInt(int(port)))})
		}
		native.Spec.Ingress = append(native.Spec.Ingress, rule)
	}
	if err := policy.ValidateNativePolicies([]policy.NativeNetworkPolicy{native}); err != nil {
		t.Fatalf("validate native engine-test policy: %v", err)
	}

	pods := make([]policy.ResolvedPod, 0, len(cgroupIDs))
	for i, cgroupID := range cgroupIDs {
		pods = append(pods, policy.ResolvedPod{
			Namespace: "default",
			Name:      fmt.Sprintf("engine-subject-%d", i),
			Labels:    map[string]string{"app": "engine-test"},
			PodIPs:    []netip.Addr{selfIPs[i]},
			CgroupIDs: []uint64{cgroupID},
			Local:     true,
		})
	}
	result, err := policy.CompileNativePolicies([]policy.NativeNetworkPolicy{native}, policy.ResolutionInput{
		NodeIPs:    nodeIPs,
		Namespaces: []policy.ResolvedNamespace{{Name: "default", Labels: map[string]string{}}},
		Pods:       pods,
	})
	if err != nil {
		t.Fatalf("compile native engine-test policy: %v", err)
	}
	if len(result.Rejected) != 0 {
		t.Fatalf("native engine-test policy was rejected: %#v", result.Rejected)
	}
	return result.PolicySet
}

func snapshotEngineMaps(t *testing.T, engine *LinuxEngine) map[string]*ebpf.Map {
	t.Helper()
	stable := make(map[string]*ebpf.Map)
	for _, name := range []string{
		engineFlowEventsPinName, "decision_counts", "decision_epoch_counts",
		"event_drops", "event_drop_epoch_counts", engineAgentStatusPinName,
	} {
		m := engine.store.maps[name]
		if m == nil {
			t.Fatalf("missing engine map %q", name)
		}
		stable[name] = m
	}
	return stable
}

func assertEngineMapsStable(t *testing.T, engine *LinuxEngine, want map[string]*ebpf.Map) {
	t.Helper()
	for name, m := range want {
		if engine.store.maps[name] != m {
			t.Fatalf("engine map %q was replaced across policy update", name)
		}
	}
}

func assertEngineDecisionCountAtLeast(t *testing.T, countsMap *ebpf.Map, reason, direction, action uint8, want uint64) {
	t.Helper()
	key := uint32((uint32(reason)*2+uint32(direction))*2 + uint32(action))
	var perCPU []uint64
	if err := countsMap.Lookup(&key, &perCPU); err != nil {
		t.Fatalf("read decision counter %d: %v", key, err)
	}
	var total uint64
	for _, count := range perCPU {
		total += count
	}
	if total < want {
		t.Fatalf("decision counter %d = %d, want at least %d", key, total, want)
	}
}

func assertEngineEventDropCountAtLeast(t *testing.T, countsMap *ebpf.Map, reason uint32, want uint64) {
	t.Helper()
	var perCPU []uint64
	if err := countsMap.Lookup(&reason, &perCPU); err != nil {
		t.Fatalf("read event drop counter %d: %v", reason, err)
	}
	var total uint64
	for _, count := range perCPU {
		total += count
	}
	if total < want {
		t.Fatalf("event drop counter %d = %d, want at least %d", reason, total, want)
	}
}

func assertEngineEpochEventDropCountAtLeast(t *testing.T, countsMap *ebpf.Map, epoch uint64, reason uint32, want uint64) {
	t.Helper()
	key := bpfEpochEventDropKey{PolicyEpoch: epoch, Reason: reason}
	var perCPU []uint64
	if err := countsMap.Lookup(&key, &perCPU); err != nil {
		t.Fatalf("read epoch %d event drop counter %d: %v", epoch, reason, err)
	}
	var total uint64
	for _, count := range perCPU {
		total += count
	}
	if total < want {
		t.Fatalf("epoch %d event drop counter %d = %d, want at least %d", epoch, reason, total, want)
	}
}

func assertEngineSlotEmpty(t *testing.T, engine *LinuxEngine, slot uint32) {
	t.Helper()
	assertEnginePolicySlotEmpty(t, engine, slot)

	var nodeKey nodeBypassKey
	var nodeValue uint8
	iter := engine.store.maps["node_bypass"].Iterate()
	for iter.Next(&nodeKey, &nodeValue) {
		if nodeKey.Slot == slot {
			t.Fatalf("node_bypass retained slot %d entry: %+v", slot, nodeKey)
		}
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iterate node_bypass: %v", err)
	}
}

func assertEnginePolicySlotEmpty(t *testing.T, engine *LinuxEngine, slot uint32) {
	t.Helper()
	var subjectKey subjectStateKey
	var subjectValue subjectStateValue
	iter := engine.store.maps["subject_state"].Iterate()
	for iter.Next(&subjectKey, &subjectValue) {
		if subjectKey.Slot == slot {
			t.Fatalf("subject_state retained slot %d entry: %+v", slot, subjectKey)
		}
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iterate subject_state: %v", err)
	}

	var selfKey selfBypassKey
	var selfValue uint8
	iter = engine.store.maps["self_bypass"].Iterate()
	for iter.Next(&selfKey, &selfValue) {
		if selfKey.Slot == slot {
			t.Fatalf("self_bypass retained slot %d entry: %+v", slot, selfKey)
		}
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iterate self_bypass: %v", err)
	}

	var ruleKey policyRuleKey
	var ruleValue uint8
	iter = engine.store.maps["policy_rules"].Iterate()
	for iter.Next(&ruleKey, &ruleValue) {
		if ruleKey.Meta>>31 == slot {
			t.Fatalf("policy_rules retained slot %d entry: %+v", slot, ruleKey)
		}
	}
	if err := iter.Err(); err != nil {
		t.Fatalf("iterate policy_rules: %v", err)
	}
}

type failingEngineSubjectLinker struct {
	cgroupID uint64
	err      error
}

func (l failingEngineSubjectLinker) Attach(_ context.Context, owner WorkloadIdentity) (subjectLink, error) {
	cgroupID := owner.CgroupID
	if cgroupID == l.cgroupID {
		return nil, l.err
	}
	return nil, fmt.Errorf("unexpected attachment request for cgroup %d", cgroupID)
}

func listenEngineTestUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback UDP: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func listenEngineTestTCP(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback TCP: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func assertEngineUDPDelivery(t *testing.T, listener *net.UDPConn, want bool) {
	t.Helper()
	if err := listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatalf("set UDP listener deadline: %v", err)
	}
	_, _, err := listener.ReadFromUDP(make([]byte, 32))
	if want && err != nil {
		t.Fatalf("expected UDP datagram to be delivered: %v", err)
	}
	if !want {
		if err == nil {
			t.Fatal("unexpected UDP datagram delivery")
		}
		var networkErr net.Error
		if !errors.As(err, &networkErr) || !networkErr.Timeout() {
			t.Fatalf("expected UDP receive timeout, got %v", err)
		}
	}
}

func assertEngineDecision(t *testing.T, event flow.RawFlowEvent, action, reason uint8, epoch, cgroupID uint64) {
	t.Helper()
	if event.SchemaVersion != 1 {
		t.Fatalf("flow event schema = %d, want 1", event.SchemaVersion)
	}
	if event.Action != action || event.Reason != reason || event.PolicyEpoch != epoch || event.CgroupID != cgroupID {
		t.Fatalf("decision event = %+v, want action=%d reason=%d epoch=%d cgroup=%d", event, action, reason, epoch, cgroupID)
	}
}

func engineHasConnectionEpoch(engine *LinuxEngine, epoch uint64) bool {
	iterator := engine.store.maps["conn_state"].Iterate()
	var key bpfConnectionKey
	var value bpfConnectionValue
	for iterator.Next(&key, &value) {
		if key.PolicyEpoch == epoch && key.Direction == flow.DirectionIngress {
			return true
		}
	}
	return false
}

func engineConnectionStateForPorts(t *testing.T, engine *LinuxEngine, cgroupID uint64, direction uint8, sourcePort, destinationPort uint16) (bpfConnectionKey, uint64) {
	t.Helper()
	iterator := engine.store.maps["conn_state"].Iterate()
	var key bpfConnectionKey
	var value bpfConnectionValue
	for iterator.Next(&key, &value) {
		if key.PolicyEpoch == 1 && key.CgroupID == cgroupID && key.Direction == direction &&
			key.Protocol == uint8(flow.ProtocolUDP) && key.SourcePort == sourcePort && key.DestinationPort == destinationPort {
			return key, value.ExpiresAtNS
		}
	}
	if err := iterator.Err(); err != nil {
		t.Fatalf("iterate connection state: %v", err)
	}
	t.Fatalf("connection state not found for cgroup %d direction %d ports %d->%d", cgroupID, direction, sourcePort, destinationPort)
	return bpfConnectionKey{}, 0
}

func startUDPRequestReplyHelper(t *testing.T, cgroup, addr string, repeatRequest bool) (*exec.Cmd, *os.File) {
	t.Helper()
	startReader, startWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("create helper start pipe: %v", err)
	}
	statusReader, statusWriter, err := os.Pipe()
	if err != nil {
		_ = startReader.Close()
		_ = startWriter.Close()
		t.Fatalf("create helper status pipe: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestCgroupUDPRequestReplyHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "ZTAP_CGROUP_REPLY_HELPER=1", "ZTAP_UDP_ADDR="+addr, "ZTAP_UDP_REPEAT_REQUEST="+strconv.FormatBool(repeatRequest))
	cmd.ExtraFiles = []*os.File{startReader, statusWriter}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = startReader.Close()
		_ = startWriter.Close()
		_ = statusReader.Close()
		_ = statusWriter.Close()
		t.Fatalf("start reply helper: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = statusReader.Close()
	})
	_ = startReader.Close()
	_ = statusWriter.Close()
	moveProcessToCgroup(t, cmd, cgroup)
	if _, err := startWriter.Write([]byte{'1'}); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("release reply helper: %v", err)
	}
	_ = startWriter.Close()
	if got := readEngineReplyResult(t, statusReader); got != 'r' {
		_ = cmd.Process.Kill()
		t.Fatalf("unexpected helper startup status %q", got)
	}
	return cmd, statusReader
}

func startTCPRequestReplyHelper(t *testing.T, cgroup, addr string) (*exec.Cmd, *os.File) {
	t.Helper()
	startReader, startWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("create TCP helper start pipe: %v", err)
	}
	statusReader, statusWriter, err := os.Pipe()
	if err != nil {
		_ = startReader.Close()
		_ = startWriter.Close()
		t.Fatalf("create TCP helper status pipe: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestCgroupTCPRequestReplyHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "ZTAP_CGROUP_TCP_REPLY_HELPER=1", "ZTAP_TCP_ADDR="+addr)
	cmd.ExtraFiles = []*os.File{startReader, statusWriter}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		_ = startReader.Close()
		_ = startWriter.Close()
		_ = statusReader.Close()
		_ = statusWriter.Close()
		t.Fatalf("start TCP reply helper: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = statusReader.Close()
	})
	_ = startReader.Close()
	_ = statusWriter.Close()
	moveProcessToCgroup(t, cmd, cgroup)
	if _, err := startWriter.Write([]byte{'1'}); err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("release TCP reply helper: %v", err)
	}
	_ = startWriter.Close()
	if got := readEngineReplyResult(t, statusReader); got != 'r' {
		_ = cmd.Process.Kill()
		t.Fatalf("unexpected TCP helper startup status %q", got)
	}
	return cmd, statusReader
}

func readEngineReplyResult(t *testing.T, reader *os.File) byte {
	t.Helper()
	type readResult struct {
		value byte
		err   error
	}
	resultCh := make(chan readResult, 1)
	go func() {
		var result [1]byte
		_, err := io.ReadFull(reader, result[:])
		resultCh <- readResult{value: result[0], err: err}
	}()
	select {
	case result := <-resultCh:
		if result.err != nil {
			t.Fatalf("read helper status: %v", result.err)
		}
		return result.value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out reading helper status")
	}
	return 0
}

func moveProcessToCgroup(t *testing.T, cmd *exec.Cmd, cgroup string) {
	t.Helper()
	expectedID, err := cgroupInodeID(cgroup)
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("inspect cgroup %s: %v", cgroup, err)
	}
	directory, resolved, err := openValidatedCgroup("/sys/fs/cgroup", cgroup, expectedID)
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("open validated cgroup %s: %v", cgroup, err)
	}
	fd, err := unix.Openat(int(directory.Fd()), "cgroup.procs", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	closeErr := directory.Close()
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("open %s/cgroup.procs without following symlinks: %v", resolved, err)
	}
	if closeErr != nil {
		_ = cmd.Process.Kill()
		_ = unix.Close(fd)
		t.Fatalf("close validated cgroup %s: %v", resolved, closeErr)
	}
	file := os.NewFile(uintptr(fd), filepath.Join(resolved, "cgroup.procs"))
	if file == nil {
		_ = cmd.Process.Kill()
		_ = unix.Close(fd)
		t.Fatalf("open %s/cgroup.procs returned no file handle", resolved)
	}
	_, writeErr := fmt.Fprintf(file, "%d\n", cmd.Process.Pid)
	closeErr = file.Close()
	if writeErr != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("move helper into cgroup: %v", writeErr)
	}
	if closeErr != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("close %s/cgroup.procs: %v", resolved, closeErr)
	}
}
