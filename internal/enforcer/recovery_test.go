package enforcer

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/saadshabir/ZTAP/internal/policy"
)

type preservingTestLink struct{ released, removed int }

func (l *preservingTestLink) Close() error  { l.released++; return nil }
func (l *preservingTestLink) Remove() error { l.removed++; return l.Close() }

type guardedTestStore struct {
	*fakePolicyStore
	identityErr error
}

func (s *guardedTestStore) ValidateCandidate(context.Context, Candidate) error {
	return s.identityErr
}

func TestRecoveredEpochZeroReportsCleanupAfterFailedFirstFlip(t *testing.T) {
	store := newFakePolicyStore()
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	if err := engine.recover(activeConfiguration{}, encodedPolicySet{}, map[uint64]subjectLink{}); err != nil {
		t.Fatal(err)
	}
	if !engine.cleanupPending() {
		t.Fatal("recovery did not schedule inactive slot cleanup")
	}
	store.flipErr = errors.New("first flip failed")
	got, err := engine.Apply(t.Context(), testCandidate(10))
	if !errors.Is(err, store.flipErr) || got != (ApplyResult{Disposition: NotCommitted, StateKnown: true}) {
		t.Fatalf("failed first flip after cleanup = %+v, %v", got, err)
	}
	if len(store.slots) != 0 || engine.cleanupPending() {
		t.Fatal("rollback left pending state")
	}
}

func TestRecoveredEnginePreservesEpochForIdenticalSnapshot(t *testing.T) {
	set := testPolicySet(10)
	encoded, err := encodePolicySet(0, set)
	if err != nil {
		t.Fatal(err)
	}
	active := activeConfiguration{Slot: 1, PolicyEpoch: 42}
	store := newFakePolicyStore()
	store.active = active
	store.slots[1] = encoded
	handle := &preservingTestLink{}
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if err := engine.recover(active, encoded, map[uint64]subjectLink{10: handle}); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(context.Background(), testCandidateForSet(set)); err != nil {
		t.Fatal(err)
	}
	if store.active != active || len(linker.links) != 0 || handle.removed != 0 {
		t.Fatalf("unchanged recovery changed enforcement: config=%+v links=%d removals=%d", store.active, len(linker.links), handle.removed)
	}
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	if handle.released != 1 || handle.removed != 0 {
		t.Fatalf("close removed pinned enforcement: %+v", handle)
	}
}

func TestRecoveredEngineDefersEntireSnapshotWhileIdentityIsUncertain(t *testing.T) {
	for _, state := range []string{"container-id-missing", "container-pending", "pod-missing", "identity-inconsistent"} {
		t.Run(state, func(t *testing.T) {
			set := testPolicySet(10)
			unisolated := policy.PolicySet{NodeIPs: set.NodeIPs}
			encoded, err := encodePolicySet(0, set)
			if err != nil {
				t.Fatal(err)
			}
			store := &guardedTestStore{fakePolicyStore: newFakePolicyStore(), identityErr: errors.New(state)}
			active := activeConfiguration{Slot: 1, PolicyEpoch: 27}
			store.active = active
			store.slots[1] = encoded
			handle := &preservingTestLink{}
			engine := newEngineCore(store, newFakeLinker(nil), nil)
			if err := engine.recover(active, encoded, map[uint64]subjectLink{10: handle}); err != nil {
				t.Fatal(err)
			}
			for _, candidate := range []policy.PolicySet{unisolated, set, testPolicySet(20)} {
				got, err := engine.Apply(t.Context(), testCandidateForSet(candidate))
				if err == nil || got != (ApplyResult{Disposition: NotCommitted, Epoch: 27, StateKnown: true, CleanupPending: true}) {
					t.Fatalf("uncertain candidate after recovery = %+v, %v", got, err)
				}
				if store.active != active || len(store.calls) != 0 || handle.removed != 0 {
					t.Fatalf("uncertainty mutated committed state: config=%+v calls=%v", store.active, store.calls)
				}
			}
			store.identityErr = nil
			if _, err := engine.Apply(context.Background(), testCandidateForSet(unisolated)); err != nil {
				t.Fatal(err)
			}
			if store.active.PolicyEpoch != 28 || handle.removed != 1 {
				t.Fatalf("resolved unisolated identity did not allow cleanup: config=%+v link=%+v", store.active, handle)
			}
		})
	}
}

func TestRecoveredEngineWaitsForRetiredReadersBeforeMutation(t *testing.T) {
	set := testPolicySet(10)
	encoded, err := encodePolicySet(0, set)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakePolicyStore()
	store.waitErr = errors.New("retired packet reader still active")
	active := activeConfiguration{Slot: 0, PolicyEpoch: 8}
	store.active = active
	handle := &preservingTestLink{}
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	if err := engine.recover(active, encoded, map[uint64]subjectLink{10: handle}); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(context.Background(), testCandidate(20)); err == nil {
		t.Fatal("reused slot while retired reader was active")
	}
	if store.active != active || len(store.calls) != 1 || store.calls[0] != "quiescent:1" || handle.removed != 0 {
		t.Fatalf("unsafe recovered cleanup: calls=%v config=%+v", store.calls, store.active)
	}
}

func TestRecoveryRejectsMissingCommittedLinkWithoutMutation(t *testing.T) {
	encoded, err := encodePolicySet(0, testPolicySet(10))
	if err != nil {
		t.Fatal(err)
	}
	store := newFakePolicyStore()
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	if err := engine.recover(activeConfiguration{Slot: 1, PolicyEpoch: 9}, encoded, map[uint64]subjectLink{}); err == nil {
		t.Fatal("adopted missing committed link")
	}
	if len(store.calls) != 0 || engine.hasApplied {
		t.Fatal("failed recovery changed state")
	}
}

func TestRecoveredClassificationChangeAcrossPublicationFailures(t *testing.T) {
	original := testPolicySet(10)
	original.ClassifiedCgroups = []uint64{10}
	encoded, err := encodePolicySet(0, original)
	if err != nil {
		t.Fatal(err)
	}
	active := activeConfiguration{Slot: 1, PolicyEpoch: 42}
	store := &lifecycleFakeStore{fakePolicyStore: newFakePolicyStore()}
	store.active, store.slots[1] = active, encoded
	// A crash left a populated but uncommitted slot. Only active_config wins.
	store.slots[0], err = encodePolicySet(0, testPolicySet(30))
	if err != nil {
		t.Fatal(err)
	}
	link := &preservingTestLink{}
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if err := engine.recover(active, encoded, map[uint64]subjectLink{10: link}); err != nil {
		t.Fatal(err)
	}
	if got, err := engine.Apply(t.Context(), testCandidateForSet(original)); err != nil || got != (ApplyResult{Disposition: Unchanged, Epoch: 42, StateKnown: true}) {
		t.Fatalf("adoption = %+v, %v", got, err)
	}
	if _, stale := store.slots[0]; stale || store.active != active {
		t.Fatalf("identical recovery left stale slot or changed config: %v", store.calls)
	}

	changed := original
	changed.ClassifiedCgroups = []uint64{10, 20}
	store.flipErr = errors.New("publication failed")
	if got, err := engine.Apply(t.Context(), testCandidateForSet(changed)); !errors.Is(err, store.flipErr) || got != (ApplyResult{Disposition: NotCommitted, Epoch: 42, StateKnown: true}) {
		t.Fatalf("flip failure = %+v, %v", got, err)
	}
	if store.active != active || !equalEncodedPolicySets(store.slots[1], encoded) || len(store.slots) != 1 {
		t.Fatalf("failed publication changed committed state: %+v", store)
	}

	store.flipErr = nil
	store.markErr = errors.New("lifecycle failed")
	if got, err := engine.Apply(t.Context(), testCandidateForSet(changed)); !errors.Is(err, store.markErr) || got != (ApplyResult{Disposition: Committed, Epoch: 43, StateKnown: true}) {
		t.Fatalf("lifecycle failure = %+v, %v", got, err)
	}
	committed := activeConfiguration{Slot: 0, PolicyEpoch: 43}
	want, err := encodePolicySet(0, changed)
	if err != nil {
		t.Fatal(err)
	}
	if store.active != committed || !equalEncodedPolicySets(store.slots[0], want) ||
		!slices.Equal(engine.ClassifiedCgroups(), []uint64{10, 20}) {
		t.Fatalf("classification was not committed: %+v %v", store.active, engine.ClassifiedCgroups())
	}
	store.markErr = nil
	store.calls = nil
	changed.ClassifiedCgroups = []uint64{20, 10}
	if got, err := engine.Apply(t.Context(), testCandidateForSet(changed)); err != nil || got != (ApplyResult{Disposition: Unchanged, Epoch: 43, StateKnown: true}) {
		t.Fatalf("lifecycle retry = %+v, %v", got, err)
	}
	if store.active != committed || len(store.calls) != 0 || store.markCalls != 3 || link.removed != 0 || len(linker.links) != 0 {
		t.Fatalf("retry should only republish lifecycle: %+v calls=%v link=%+v", store, store.calls, link)
	}
}
