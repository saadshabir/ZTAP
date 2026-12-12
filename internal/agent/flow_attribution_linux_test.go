//go:build linux

package agent

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/flow"
	"github.com/saadshabir/ZTAP/internal/policy"
	"github.com/saadshabir/ZTAP/internal/telemetry"
)

func publishFlowSubjects(history *flowDecisionHistory, epoch uint64, disposition enforcer.Disposition, subjects map[uint64]telemetry.PodIdentity) {
	p := flowPublication{history: history, subjects: subjects, nowNS: monotonicNowNS}
	p.Lock()
	defer p.Unlock()
	p.Publish(epoch, disposition)
}

func TestFlowReaderWaitsForMetadataDuringPublication(t *testing.T) {
	history := &flowDecisionHistory{}
	p := flowPublication{history: history, subjects: map[uint64]telemetry.PodIdentity{41: {UID: "new"}}}
	p.Lock()
	got := make(chan string, 1)
	go func() {
		got <- history.subject(flow.FlowEvent{PolicyEpoch: 6, KernelTimeNS: 1, CgroupID: 41}).UID
	}()
	if history.mu.TryRLock() {
		history.mu.RUnlock()
		t.Error("reader lock was available before publication")
	}
	p.Publish(6, enforcer.Committed)
	p.Unlock()
	if uid := <-got; uid != "new" {
		t.Fatalf("flow arriving during publication got UID %q", uid)
	}
}

func TestFlowAttributionKeepsCommittedPodWithDelayedEvent(t *testing.T) {
	history := &flowDecisionHistory{}
	pod := func(uid string) map[uint64]telemetry.PodIdentity {
		return flowSubjects([]policy.ResolvedPod{{Name: "pod", Namespace: "fixtures", UID: uid,
			PodIPs: []netip.Addr{netip.MustParseAddr("10.0.0.5")}, CgroupIDs: []uint64{41}, Local: true}})
	}
	old, replacement := pod("old"), pod("replacement")
	publishFlowSubjects(history, 5, enforcer.Committed, old)
	requireFlowUID(t, history, 6, 1, "")
	publishFlowSubjects(history, 6, enforcer.Committed, replacement)
	publishFlowSubjects(history, 5, enforcer.Unchanged, replacement)
	requireFlowUID(t, history, 5, 1, "old")
	requireFlowUID(t, history, 6, 1, "replacement")
	for epoch := uint64(7); epoch < 7+flowIdentityEpochs; epoch++ {
		publishFlowSubjects(history, epoch, enforcer.Committed, replacement)
	}
	requireFlowUID(t, history, 5, 1, "")
}

func TestFlowAttributionClockFailureDoesNotReuseStaleMirror(t *testing.T) {
	history := &flowDecisionHistory{}
	const latest = flowIdentityEpochs
	for epoch := uint64(1); epoch < latest; epoch++ {
		publishFlowSubjects(history, epoch, enforcer.Committed, map[uint64]telemetry.PodIdentity{41: {UID: "previous"}})
	}
	publishFlowSubjects(history, latest, enforcer.Committed, map[uint64]telemetry.PodIdentity{41: {UID: "old"}})
	clockErr := errors.New("clock unavailable")
	p := flowPublication{
		history: history, subjects: map[uint64]telemetry.PodIdentity{41: {UID: "replacement"}},
		nowNS: func() (uint64, error) { return 0, clockErr },
	}
	p.Lock()
	p.Publish(latest, enforcer.Unchanged)
	p.Unlock()
	if !errors.Is(p.cutoffErr, clockErr) {
		t.Fatal("lost attribution error")
	}
	requireFlowUID(t, history, 1, 1, "previous")
	requireFlowUID(t, history, latest, 99, "")
	p.nowNS = func() (uint64, error) { return 100, nil }
	p.Lock()
	p.Publish(latest, enforcer.Unchanged)
	p.Unlock()
	requireFlowUID(t, history, latest, 99, "")
	requireFlowUID(t, history, latest, 100, "")
	requireFlowUID(t, history, latest, 101, "replacement")
	// Only a new commit should evict the oldest retained epoch.
	requireFlowUID(t, history, 1, 1, "previous")
	publishFlowSubjects(history, latest+1, enforcer.Committed, p.subjects)
	requireFlowUID(t, history, 1, 1, "")
	requireFlowUID(t, history, 2, 1, "previous")
}

func TestMirrorRecreationUpdatesAttributionWithinPolicyEpoch(t *testing.T) {
	history := &flowDecisionHistory{}
	old := map[uint64]telemetry.PodIdentity{41: {UID: "original"}}
	current := map[uint64]telemetry.PodIdentity{41: {UID: "recreated"}}
	publishFlowSubjects(history, 5, enforcer.Committed, old)
	before, err := monotonicNowNS()
	if err != nil {
		t.Fatal(err)
	}
	for range flowIdentityEpochs + 1 {
		publishFlowSubjects(history, 5, enforcer.Unchanged, current)
	}
	after, err := monotonicNowNS()
	if err != nil {
		t.Fatal(err)
	}
	requireFlowUID(t, history, 5, before, "original")
	requireFlowUID(t, history, 5, after+1, "recreated")
}

func TestBufferedFlowsRetainEachCgroupsIdentityHistory(t *testing.T) {
	history := &flowDecisionHistory{}
	subjects := func(firstMirror, secondMirror string) map[uint64]telemetry.PodIdentity {
		return map[uint64]telemetry.PodIdentity{
			10: {UID: "stable", Namespace: "apps"},
			11: {UID: firstMirror, Namespace: "apps"},
			12: {UID: secondMirror, Namespace: "apps"},
		}
	}
	publishFlowSubjects(history, 5, enforcer.Committed, subjects("first", "second"))
	for _, update := range []map[uint64]telemetry.PodIdentity{
		subjects("replacement", "second"),
		subjects("replacement", "another"),
		subjects("replacement", "latest"),
	} {
		publishFlowSubjects(history, 5, enforcer.Unchanged, update)
	}
	// All three events were buffered at the beginning of the epoch. Only the
	// second mirror changed twice and exhausted its own retained history.
	for id, want := range map[uint64]string{10: "stable", 11: "first", 12: ""} {
		identity := history.subject(flow.FlowEvent{PolicyEpoch: 5, CgroupID: id, KernelTimeNS: 1})
		if identity.UID != want || excludeFlowSubject(identity, []string{"kube-system"}) != (want == "") {
			t.Errorf("buffered flow for cgroup %d: got %+v, want UID %q", id, identity, want)
		}
	}
}

func TestRecoveredFlowEpochExcludesOldRingRecords(t *testing.T) {
	before, err := monotonicNowNS()
	if err != nil {
		t.Fatal(err)
	}
	history := &flowDecisionHistory{}
	publishFlowSubjects(history, 5, enforcer.Unchanged, map[uint64]telemetry.PodIdentity{41: {UID: "current"}})
	after, err := monotonicNowNS()
	if err != nil {
		t.Fatal(err)
	}
	requireFlowUID(t, history, 5, before, "")
	requireFlowUID(t, history, 5, after+1, "current")
	requireFlowUID(t, history, 4, after+1, "")
}

func requireFlowUID(t *testing.T, history *flowDecisionHistory, epoch, ns uint64, want string) {
	t.Helper()
	if got := history.subject(flow.FlowEvent{PolicyEpoch: epoch, CgroupID: 41, KernelTimeNS: ns}).UID; got != want {
		t.Errorf("epoch %d at %d: subject = %q, want %q", epoch, ns, got, want)
	}
}

func TestFlowNamespaceExclusionsAfterRecovery(t *testing.T) {
	history := &flowDecisionHistory{}
	subject := telemetry.PodIdentity{UID: "agent-pod", Namespace: "ztap-system"}
	before, err := monotonicNowNS()
	if err != nil {
		t.Fatal(err)
	}
	publishFlowSubjects(history, 5, enforcer.Unchanged, map[uint64]telemetry.PodIdentity{41: subject})
	buffered := history.subject(flow.FlowEvent{PolicyEpoch: 5, CgroupID: 41, KernelTimeNS: before})
	exclusions := []string{subject.Namespace}
	if !excludeFlowSubject(buffered, exclusions) || !excludeFlowSubject(subject, exclusions) {
		t.Fatal("namespace filter must omit both unresolved and excluded subjects")
	}
	if excludeFlowSubject(buffered, nil) || excludeFlowSubject(subject, []string{"another-namespace"}) {
		t.Fatal("unexpectedly excluded an eligible record")
	}
}
