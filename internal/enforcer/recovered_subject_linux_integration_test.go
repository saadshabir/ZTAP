//go:build linux && integration

package enforcer

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/saadshabir/ZTAP/internal/policy"
)

func TestLinuxRecoveryPreservesLiveSubjectDuringIdentityUncertainty(t *testing.T) {
	requireLinuxEBPFRoot(t)
	cgroup := createTestCgroup(t)
	id := mustCgroupID(t, cgroup)
	root := createEngineTestBPFFSRoot(t)
	opts := LinuxEngineOptions{BPFFSRoot: root}
	engine, err := NewLinuxEngine(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	listener := listenEngineTestUDP(t)
	port := uint16(listener.LocalAddr().(*net.UDPAddr).Port)
	set := restartProofPolicy(id, port, port)
	set.ClassifiedCgroups = []uint64{id}
	if _, err := engine.Apply(context.Background(), Candidate{Policy: set, Owners: cgroupOwners(t, cgroup)}); err != nil {
		t.Fatal(err)
	}
	key := bpfConnectionKey{CgroupID: id, PolicyEpoch: 1, SourcePort: 12345, DestinationPort: port, Protocol: policy.ProtocolUDP}
	value := bpfConnectionValue{ExpiresAtNS: ^uint64(0)}
	if err := engine.store.maps["conn_state"].Put(&key, &value); err != nil {
		t.Fatal(err)
	}
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := NewLinuxEngine(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replacement.Close() }()
	unisolated := policy.PolicySet{NodeIPs: set.NodeIPs}
	wrong := testCgroupOwner(t, cgroup)
	wrong.PodUID = "different-pod"
	for state, candidate := range map[string]Candidate{
		"pod missing":            {Policy: unisolated},
		"missing owner on no-op": {Policy: set},
		"changed owner on no-op": {Policy: set, Owners: map[uint64]WorkloadIdentity{id: wrong}},
	} {
		if _, err := replacement.Apply(t.Context(), candidate); !errors.Is(err, ErrIdentityUncertain) {
			t.Fatalf("%s: expected identity uncertainty, got %v", state, err)
		}
		if replacement.active.PolicyEpoch != 1 {
			t.Fatal("identity uncertainty advanced epoch")
		}
		var recovered bpfConnectionValue
		if err := replacement.store.maps["conn_state"].Lookup(&key, &recovered); err != nil || recovered != value {
			t.Fatalf("lost reply state: %+v %v", recovered, err)
		}
		for direction := range 2 {
			handle, err := link.LoadPinnedLink(filepath.Join(root, "ztap", subjectPinName(id, direction)), nil)
			if err != nil {
				t.Fatal(err)
			}
			info, err := handle.Info()
			_ = handle.Close()
			if err != nil || info.Cgroup() == nil || info.Cgroup().CgroupId != id {
				t.Fatalf("lost directional protection: %+v %v", info, err)
			}
		}
	}
	if _, err := replacement.Apply(context.Background(), Candidate{Policy: set, Owners: cgroupOwners(t, cgroup)}); err != nil {
		t.Fatal(err)
	}
	if replacement.active.PolicyEpoch != 1 {
		t.Fatal("unchanged resolved identity invalidated reply epoch")
	}
	unisolated.ClassifiedCgroups = []uint64{id}
	if _, err := replacement.Apply(context.Background(), Candidate{Policy: unisolated, Owners: cgroupOwners(t, cgroup)}); err != nil {
		t.Fatal(err)
	}
	// A classified workload with no subject links still requires live
	// ownership evidence before it can disappear from the active slot.
	if _, err := replacement.Apply(t.Context(), Candidate{Policy: policy.PolicySet{NodeIPs: set.NodeIPs}}); !errors.Is(err, ErrIdentityUncertain) || replacement.active.PolicyEpoch != 2 {
		t.Fatalf("omitted live classification: epoch=%d, err=%v", replacement.active.PolicyEpoch, err)
	}
	for direction := range 2 {
		if _, err := os.Lstat(filepath.Join(root, "ztap", subjectPinName(id, direction))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("verified unisolated subject retained link: %v", err)
		}
	}
}

func TestLinuxRecoveryRejectsForeignMapWithoutRemovingProtection(t *testing.T) {
	requireLinuxEBPFRoot(t)
	cgroup := createTestCgroup(t)
	id := mustCgroupID(t, cgroup)
	root := createEngineTestBPFFSRoot(t)
	opts := LinuxEngineOptions{BPFFSRoot: root}
	engine, err := NewLinuxEngine(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = engine.Close() }()
	allowed, denied := listenEngineTestUDP(t), listenEngineTestUDP(t)
	port := uint16(allowed.LocalAddr().(*net.UDPAddr).Port)
	if _, err := engine.Apply(context.Background(), Candidate{Policy: restartProofPolicy(id, port, port), Owners: cgroupOwners(t, cgroup)}); err != nil {
		t.Fatal(err)
	}
	original, err := engine.store.maps["subject_state"].Clone()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = original.Close() }()
	spec, err := loadEngine()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := ebpf.NewMap(spec.Maps["subject_state"])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = foreign.Close() }()
	path := filepath.Join(root, "ztap", "subject_state")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := foreign.Pin(path); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = os.Remove(path)
		if err := original.Pin(path); err != nil {
			t.Error(err)
		}
	}()
	if replacement, err := NewLinuxEngine(context.Background(), opts); err == nil {
		_ = replacement.Close()
		t.Fatal("adopted a same-layout foreign map")
	}
	runUDPSendHelperInCgroup(t, cgroup, allowed.LocalAddr().String())
	assertEngineUDPDelivery(t, allowed, true)
	runUDPSendHelperInCgroup(t, cgroup, denied.LocalAddr().String())
	assertEngineUDPDelivery(t, denied, false)
}

func TestLinuxRecoveryAllowsConfirmedCgroupReplacement(t *testing.T) {
	requireLinuxEBPFRoot(t)
	cgroup := createTestCgroup(t)
	oldID := mustCgroupID(t, cgroup)
	root := createEngineTestBPFFSRoot(t)
	options := LinuxEngineOptions{BPFFSRoot: root}
	engine, err := NewLinuxEngine(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	stale := Candidate{Policy: restartProofPolicy(oldID, 1, 1), Owners: cgroupOwners(t, cgroup)}
	if _, err := engine.Apply(context.Background(), stale); err != nil {
		t.Fatal(err)
	}
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cgroup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	newID := mustCgroupID(t, cgroup)
	if newID == oldID {
		t.Fatal("replacement inherited the old kernel cgroup ID")
	}
	replacement, err := NewLinuxEngine(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replacement.Close() }()
	if _, err := replacement.Apply(t.Context(), stale); !errors.Is(err, ErrIdentityUncertain) || replacement.active.PolicyEpoch != 1 {
		t.Fatalf("accepted stale owner after cgroup replacement: epoch=%d, err=%v", replacement.active.PolicyEpoch, err)
	}
	set := restartProofPolicy(newID, 1, 1)
	if _, err := replacement.Apply(context.Background(), Candidate{Policy: set, Owners: cgroupOwners(t, cgroup)}); err != nil {
		t.Fatalf("kernel-confirmed disappearance prevented replacement: %v", err)
	}
	if replacement.active.PolicyEpoch != 2 {
		t.Fatal("replacement did not commit a new identity epoch")
	}
	for direction := range 2 {
		if _, err := os.Stat(filepath.Join(root, "ztap", subjectPinName(oldID, direction))); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("dead cgroup retained an authorization pin")
		}
		handle, err := link.LoadPinnedLink(filepath.Join(root, "ztap", subjectPinName(newID, direction)), nil)
		if err != nil {
			t.Fatal(err)
		}
		info, err := handle.Info()
		_ = handle.Close()
		if err != nil || info.Cgroup() == nil || info.Cgroup().CgroupId != newID {
			t.Fatal("new attachment targets a stale cgroup identity")
		}
	}
}

// Simulate a previous writer with incompatible packet semantics. Restore the
// test inventory before explicit cleanup, even when an assertion fails.
func TestLinuxUpgradeRefusesIncompatibleSemantics(t *testing.T) {
	requireLinuxEBPFRoot(t)
	group := createTestCgroup(t)
	id := mustCgroupID(t, group)
	opts := LinuxEngineOptions{BPFFSRoot: createEngineTestBPFFSRoot(t)}
	engine, err := NewLinuxEngine(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = engine.Close() }()
	allowed, denied := listenEngineTestUDP(t), listenEngineTestUDP(t)
	port := uint16(allowed.LocalAddr().(*net.UDPAddr).Port)
	if _, err := engine.Apply(t.Context(), Candidate{Policy: restartProofPolicy(id, port, port), Owners: cgroupOwners(t, group)}); err != nil {
		t.Fatal(err)
	}
	metadata, err := engine.store.maps[durableMetadataPin].Clone()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = metadata.Close() }()
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	var zero uint32
	var original durableMetadata
	if err := metadata.Lookup(&zero, &original); err != nil {
		t.Fatal(err)
	}
	incompatible := original
	incompatible.Semantics--
	if err := metadata.Put(&zero, &incompatible); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := metadata.Put(&zero, &original); err != nil {
			t.Error(err)
		}
	}()
	replacement, err := NewLinuxEngine(t.Context(), opts)
	if err == nil {
		_ = replacement.Close()
		t.Fatal("adopted incompatible semantics")
	}
	var after durableMetadata
	if err := metadata.Lookup(&zero, &after); err != nil || after != incompatible {
		t.Fatalf("refused upgrade changed durable metadata: %v", err)
	}
	runUDPSendHelperInCgroup(t, group, allowed.LocalAddr().String())
	assertEngineUDPDelivery(t, allowed, true)
	runUDPSendHelperInCgroup(t, group, denied.LocalAddr().String())
	assertEngineUDPDelivery(t, denied, false)
}
