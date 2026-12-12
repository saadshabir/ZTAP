package enforcer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/saadshabir/ZTAP/internal/policy"
)

type fakePolicyStore struct {
	active       activeConfiguration
	slots        map[uint32]encodedPolicySet
	calls        []string
	callSequence *[]string
	populateErr  error
	flipErr      error
	waitErr      error
	clearErr     map[uint32]int
	closed       int
	partialWrite bool
	closeErr     error
	populateHook func()
}

func newFakePolicyStore(sequence ...*[]string) *fakePolicyStore {
	store := &fakePolicyStore{slots: make(map[uint32]encodedPolicySet), clearErr: make(map[uint32]int)}
	if len(sequence) > 0 {
		store.callSequence = sequence[0]
	}
	return store
}

func (s *fakePolicyStore) record(call string) {
	s.calls = append(s.calls, call)
	if s.callSequence != nil {
		*s.callSequence = append(*s.callSequence, call)
	}
}

func (s *fakePolicyStore) ValidateCandidate(_ context.Context, candidate Candidate) error {
	return candidate.validateOwners(false)
}

func (s *fakePolicyStore) MarkEnforcing() error { return nil }
func (s *fakePolicyStore) MarkStopping() error  { return nil }

func (s *fakePolicyStore) ClearSlot(slot uint32) error {
	s.record("clear:" + slotString(slot))
	if s.clearErr[slot] > 0 {
		s.clearErr[slot]--
		return errors.New("injected clear failure")
	}
	delete(s.slots, slot)
	return nil
}

func (s *fakePolicyStore) PopulateSlot(_ context.Context, slot uint32, set encodedPolicySet, _ map[uint64]WorkloadIdentity) error {
	s.record("populate:" + slotString(slot))
	if s.partialWrite || s.populateErr == nil {
		s.slots[slot] = set
	}
	if s.populateHook != nil {
		s.populateHook()
	}
	return s.populateErr
}

func (s *fakePolicyStore) Flip(config activeConfiguration) error {
	s.record("flip:" + slotString(config.Slot))
	if s.flipErr != nil {
		return s.flipErr
	}
	s.active = config
	return nil
}

func (s *fakePolicyStore) WaitQuiescent(_ context.Context, slot uint32) error {
	s.record("quiescent:" + slotString(slot))
	return s.waitErr
}

func (s *fakePolicyStore) Close() error {
	s.closed++
	s.record("store-close")
	return s.closeErr
}

type fakeLinker struct {
	links        map[uint64]*fakeLink
	attachErr    map[uint64]error
	partialLinks map[uint64]subjectLink
	callSequence *[]string
}

func newFakeLinker(sequence *[]string) *fakeLinker {
	return &fakeLinker{
		links:        make(map[uint64]*fakeLink),
		attachErr:    make(map[uint64]error),
		partialLinks: make(map[uint64]subjectLink),
		callSequence: sequence,
	}
}

func (l *fakeLinker) Attach(_ context.Context, owner WorkloadIdentity) (subjectLink, error) {
	cgroupID := owner.CgroupID
	if l.callSequence != nil {
		*l.callSequence = append(*l.callSequence, "attach:"+uintString(cgroupID))
	}
	if err := l.attachErr[cgroupID]; err != nil {
		return l.partialLinks[cgroupID], err
	}
	link := &fakeLink{cgroupID: cgroupID, callSequence: l.callSequence}
	l.links[cgroupID] = link
	return link, nil
}

type fakeLink struct {
	cgroupID     uint64
	closed       int
	removed      int
	removeErr    error
	callSequence *[]string
}

func (l *fakeLink) Close() error {
	l.closed++
	if l.callSequence != nil {
		*l.callSequence = append(*l.callSequence, "close-link:"+uintString(l.cgroupID))
	}
	return nil
}

func (l *fakeLink) Remove() error {
	l.removed++
	if l.callSequence != nil {
		*l.callSequence = append(*l.callSequence, "remove-link:"+uintString(l.cgroupID))
	}
	return l.removeErr
}

func TestEngineApplyPublishesCompleteCandidateAndDetachesRemovedSubjectsAfterFlip(t *testing.T) {
	sequence := make([]string, 0)
	store := newFakePolicyStore(&sequence)
	linker := newFakeLinker(&sequence)
	engine := newEngineCore(store, linker, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if store.active != (activeConfiguration{Slot: 1, PolicyEpoch: 1}) {
		t.Fatalf("first active config = %+v", store.active)
	}
	if indexOf(sequence, "quiescent:0") < 0 {
		t.Fatalf("first commit did not retire slot 0: %v", sequence)
	}
	if linker.links[10].removed != 0 {
		t.Fatal("new subject link was removed after successful commit")
	}

	sequence = sequence[:0]
	linker.callSequence = &sequence
	if _, err := engine.Apply(context.Background(), testCandidate(20)); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if store.active != (activeConfiguration{Slot: 0, PolicyEpoch: 2}) {
		t.Fatalf("second active config = %+v", store.active)
	}
	if linker.links[10].removed != 1 {
		t.Fatalf("obsolete subject link removed %d times, want 1", linker.links[10].removed)
	}
	if got := indexOf(sequence, "flip:0"); got < 0 {
		t.Fatalf("missing candidate flip in sequence %v", sequence)
	}
	if flip, removeOld := indexOf(sequence, "flip:0"), indexOf(sequence, "remove-link:10"); removeOld <= flip {
		t.Fatalf("old link removed before commit: %v", sequence)
	}
	if indexOf(sequence, "quiescent:1") < 0 {
		t.Fatalf("second commit did not retire slot 1: %v", sequence)
	}
	if slot := store.slots[0]; len(slot.Subjects) != 1 || slot.Subjects[0].Key.CgroupID != 20 {
		t.Fatalf("active candidate slot was not populated: %+v", slot)
	}
	if _, exists := store.slots[1]; exists {
		t.Fatal("old slot was not garbage-collected after readers quiesced")
	}
}

func TestEngineApplyRollsBackPartialPopulationAndLinkAttachment(t *testing.T) {
	store := newFakePolicyStore()
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	store.populateErr = errors.New("injected map write failure")
	store.partialWrite = true
	got, err := engine.Apply(t.Context(), testCandidate(20))
	if !errors.Is(err, store.populateErr) || got != (ApplyResult{Disposition: NotCommitted, Epoch: 1, StateKnown: true}) {
		t.Fatalf("partial population = %+v, %v", got, err)
	}
	if store.active != (activeConfiguration{Slot: 1, PolicyEpoch: 1}) {
		t.Fatalf("failed population changed active config: %+v", store.active)
	}
	if _, exists := store.slots[0]; exists {
		t.Fatal("partially populated candidate slot was not cleared")
	}
	if linker.links[10].removed != 0 {
		t.Fatal("failed candidate disturbed the active subject link")
	}

	store.populateErr = nil
	store.partialWrite = false
	linker.attachErr[20] = errors.New("injected attach failure")
	got, err = engine.Apply(t.Context(), testCandidate(20))
	if !errors.Is(err, linker.attachErr[20]) || got != (ApplyResult{Disposition: NotCommitted, Epoch: 1, StateKnown: true}) {
		t.Fatalf("failed attachment = %+v, %v", got, err)
	}
	if store.active != (activeConfiguration{Slot: 1, PolicyEpoch: 1}) {
		t.Fatalf("failed attachment changed active config: %+v", store.active)
	}
	if _, exists := store.slots[0]; exists {
		t.Fatal("candidate slot remained populated after attachment failure")
	}
}

func TestEngineApplyCancellationAfterPopulationClearsCandidate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := newFakePolicyStore()
	store.populateHook = cancel
	engine := newEngineCore(store, newFakeLinker(nil), nil)

	_, err := engine.Apply(ctx, testCandidate(10))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation error = %v, want context.Canceled", err)
	}
	if store.active != (activeConfiguration{}) {
		t.Fatalf("cancellation changed active configuration: %+v", store.active)
	}
	if len(store.slots) != 0 {
		t.Fatalf("candidate slot remained populated after cancellation: %+v", store.slots)
	}
}

func TestEngineApplyCancellationWhileWaitingForLifecycleLock(t *testing.T) {
	store := newFakePolicyStore()
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	engine.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	got, err := engine.Apply(ctx, testCandidate(10))
	engine.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) || got != (ApplyResult{}) {
		t.Fatalf("waiting apply = %+v, %v, want unknown state and context deadline", got, err)
	}
	if len(store.calls) != 0 {
		t.Fatalf("waiting apply mutated store: %v", store.calls)
	}
}

func TestEngineApplyFlipFailureRemovesOnlyNewLinks(t *testing.T) {
	store := newFakePolicyStore()
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	store.flipErr = errors.New("injected config map update failure")
	_, err := engine.Apply(context.Background(), testCandidate(20))
	if err == nil || !strings.Contains(err.Error(), "config map update failure") {
		t.Fatalf("flip error = %v", err)
	}
	if store.active != (activeConfiguration{Slot: 1, PolicyEpoch: 1}) {
		t.Fatalf("failed flip changed active config: %+v", store.active)
	}
	if linker.links[20].removed != 1 {
		t.Fatalf("candidate link removed %d times, want 1", linker.links[20].removed)
	}
	if linker.links[10].removed != 0 {
		t.Fatal("failed flip disturbed the prior active link")
	}
	if _, exists := store.slots[0]; exists {
		t.Fatal("candidate slot remained populated after flip failure")
	}
}

func TestEngineApplySurfacesLifecycleStatusFailureAfterCommit(t *testing.T) {
	store := &lifecycleFakeStore{fakePolicyStore: newFakePolicyStore()}
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	store.markErr = errors.New("injected status publication failure")
	_, err := engine.Apply(context.Background(), testCandidate(20))
	if err == nil || !strings.Contains(err.Error(), "status publication failure") {
		t.Fatalf("lifecycle status error = %v, want wrapped publication failure", err)
	}
	if store.active != (activeConfiguration{Slot: 0, PolicyEpoch: 2}) {
		t.Fatalf("committed config = %+v, want candidate despite status failure", store.active)
	}
	if linker.links[10].removed != 1 || linker.links[20].removed != 0 {
		t.Fatalf("link lifecycle after status failure: old=%d new=%d", linker.links[10].removed, linker.links[20].removed)
	}
}

func TestEngineClosePublishesStoppingBeforeReleasingHandles(t *testing.T) {
	sequence := make([]string, 0)
	store := &lifecycleFakeStore{fakePolicyStore: newFakePolicyStore(&sequence)}
	linker := newFakeLinker(&sequence)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	sequence = sequence[:0]
	if err := engine.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if stopping, release := indexOf(sequence, "stopping"), indexOf(sequence, "close-link:10"); stopping < 0 || release < 0 || stopping >= release || linker.links[10].removed != 0 {
		t.Fatalf("shutdown sequence = %v, want stopping before local release without removal", sequence)
	}
	if store.stopCalls != 1 {
		t.Fatalf("stopping lifecycle publications = %d, want 1", store.stopCalls)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if store.stopCalls != 1 {
		t.Fatalf("stopping lifecycle publications after second close = %d, want 1", store.stopCalls)
	}
}

func TestEngineApplyRetriesDeferredSlotCleanupBeforeReuse(t *testing.T) {
	store := newFakePolicyStore()
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	store.waitErr = errors.New("packet readers did not quiesce")
	result, err := engine.Apply(t.Context(), testCandidate(20))
	if err != nil || result != (ApplyResult{Disposition: Committed, Epoch: 2, StateKnown: true, CleanupPending: true}) {
		t.Fatalf("commit with deferred cleanup: %+v, %v", result, err)
	}
	if engine.pendingCleanup == nil || *engine.pendingCleanup != 1 {
		t.Fatalf("pending cleanup = %v, want slot 1", engine.pendingCleanup)
	}
	committed := store.active

	store.waitErr = nil
	store.clearErr[1] = 1
	result, err = engine.Apply(t.Context(), testCandidate(20))
	if err == nil || result != (ApplyResult{Disposition: NotCommitted, Epoch: 2, StateKnown: true, CleanupPending: true}) {
		t.Fatalf("blocked cleanup retry: %+v, %v", result, err)
	}
	if store.active != committed {
		t.Fatalf("failed cleanup retry changed active config: %+v", store.active)
	}
	if engine.pendingCleanup == nil || *engine.pendingCleanup != 1 {
		t.Fatalf("pending cleanup lost after retry failure: %v", engine.pendingCleanup)
	}

	result, err = engine.Apply(t.Context(), testCandidate(20))
	if err != nil || result != (ApplyResult{Disposition: Unchanged, Epoch: 2, StateKnown: true}) {
		t.Fatalf("apply after cleanup succeeds: %+v, %v", result, err)
	}
	if engine.pendingCleanup != nil {
		t.Fatalf("pending cleanup remained after successful reuse: %v", engine.pendingCleanup)
	}
	if store.active != committed {
		t.Fatalf("cleanup of unchanged policy advanced config: %+v", store.active)
	}
}

func TestEngineUnchangedPolicyPreservesEpochAndMapContents(t *testing.T) {
	store := newFakePolicyStore()
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	desired := testPolicySet(10)
	desired.NodeIPs = append(desired.NodeIPs, netip.MustParseAddr("192.0.2.2"))
	desired.Subjects = append(desired.Subjects, testPolicySet(20).Subjects...)
	desired.Rules = append(desired.Rules, testPolicySet(20).Rules...)
	if _, err := engine.Apply(t.Context(), testCandidateForSet(desired)); err != nil {
		t.Fatal(err)
	}
	committed := store.active
	store.calls = nil
	// Reordering, duplicate entries, and mutation of the original caller's
	// slices must not change the cached, canonical map contents.
	desired.Subjects[0], desired.Subjects[1] = desired.Subjects[1], desired.Subjects[0]
	desired.NodeIPs[0], desired.NodeIPs[1] = desired.NodeIPs[1], desired.NodeIPs[0]
	desired.NodeIPs = append(desired.NodeIPs, desired.NodeIPs[0])
	desired.Rules[0], desired.Rules[1] = desired.Rules[1], desired.Rules[0]
	desired.Rules = append(desired.Rules, desired.Rules[0])
	desired.Subjects[0].PodIPs = append(desired.Subjects[0].PodIPs, desired.Subjects[0].PodIPs[0])
	if _, err := engine.Apply(t.Context(), testCandidateForSet(desired)); err != nil {
		t.Fatal(err)
	}
	if store.active != committed || len(store.calls) != 0 {
		t.Fatalf("unchanged policy mutated maps: config=%+v calls=%v", store.active, store.calls)
	}
	desired.Rules[0].Port++
	if _, err := engine.Apply(t.Context(), testCandidateForSet(desired)); err != nil {
		t.Fatal(err)
	}
	if store.active.PolicyEpoch != committed.PolicyEpoch+1 {
		t.Fatalf("changed rule did not advance epoch: %+v", store.active)
	}
}

func TestEngineUnchangedPolicyRetriesLifecyclePublication(t *testing.T) {
	store := &lifecycleFakeStore{fakePolicyStore: newFakePolicyStore(), markErr: errors.New("status unavailable")}
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	if _, err := engine.Apply(t.Context(), testCandidate(10)); err == nil {
		t.Fatal("expected lifecycle publication failure")
	}
	committed := store.active
	store.calls = nil
	store.markErr = nil
	if _, err := engine.Apply(t.Context(), testCandidate(10)); err != nil {
		t.Fatal(err)
	}
	if store.active != committed || len(store.calls) != 0 || store.markCalls != 2 {
		t.Fatalf("publication retry: config=%+v calls=%v publications=%d", store.active, store.calls, store.markCalls)
	}
}

func TestEngineApplyDefersInactiveSlotCleanupFailure(t *testing.T) {
	store := newFakePolicyStore()
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	// Slot zero is the next candidate after the first commit. A failed clear
	// must block population and remain scheduled for retry on the next apply.
	store.clearErr[0] = 1
	if _, err := engine.Apply(context.Background(), testCandidate(20)); err == nil || !strings.Contains(err.Error(), "clear inactive policy slot 0") {
		t.Fatalf("inactive-slot cleanup error = %v, want clear failure", err)
	}
	if engine.active != (activeConfiguration{Slot: 1, PolicyEpoch: 1}) {
		t.Fatalf("failed inactive-slot cleanup changed active config: %+v", engine.active)
	}
	if engine.pendingCleanup == nil || *engine.pendingCleanup != 0 {
		t.Fatalf("pending cleanup = %v, want slot 0", engine.pendingCleanup)
	}
	if engine.slotCleanupFailures != 1 {
		t.Fatalf("slot cleanup failures = %d, want 1", engine.slotCleanupFailures)
	}

	if _, err := engine.Apply(context.Background(), testCandidate(20)); err != nil {
		t.Fatalf("apply after deferred inactive-slot cleanup: %v", err)
	}
	if engine.pendingCleanup != nil {
		t.Fatalf("pending cleanup remained after retry: %v", engine.pendingCleanup)
	}
}

func TestEngineApplyRejectsInvalidInputAndEpochWrapBeforeMutation(t *testing.T) {
	store := newFakePolicyStore()
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	invalid := testPolicySet(10)
	invalid.NodeIPs = nil
	if _, err := engine.Apply(context.Background(), testCandidateForSet(invalid)); err == nil {
		t.Fatal("expected invalid policy set to be rejected")
	}
	if len(store.calls) != 0 {
		t.Fatalf("invalid input mutated engine state: %v", store.calls)
	}

	engine.active.PolicyEpoch = math.MaxUint64
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err == nil || !strings.Contains(err.Error(), "epoch exhausted") {
		t.Fatalf("epoch exhaustion error = %v", err)
	}
	if len(store.calls) != 0 {
		t.Fatalf("epoch overflow mutated engine state: %v", store.calls)
	}
}

func TestEngineCloseIsIdempotentAndClosesOwnedResources(t *testing.T) {
	store := newFakePolicyStore()
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if store.closed != 1 || linker.links[10].closed != 1 {
		t.Fatalf("close counts: store=%d links=%d", store.closed, linker.links[10].closed)
	}
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err == nil {
		t.Fatal("apply after close should fail")
	}
}

func TestEngineApplyRetriesCleanupOfPartialAttachBeforeNextCandidate(t *testing.T) {
	store := newFakePolicyStore()
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	partial := &retryingFakeLink{failures: 1}
	linker.attachErr[20] = errors.New("ingress attach failed")
	linker.partialLinks[20] = partial
	result, err := engine.Apply(t.Context(), testCandidate(20))
	if !errors.Is(err, linker.attachErr[20]) || result != (ApplyResult{Disposition: NotCommitted, Epoch: 1, StateKnown: true, CleanupPending: true}) {
		t.Fatalf("partial attach: %+v, %v", result, err)
	}
	if partial.attempts != 1 || len(engine.orphanLinks[20]) != 1 {
		t.Fatalf("partial attach cleanup attempts=%d orphans=%v", partial.attempts, engine.orphanLinks)
	}
	if store.active != (activeConfiguration{Slot: 1, PolicyEpoch: 1}) {
		t.Fatalf("failed partial attach changed active config: %+v", store.active)
	}

	delete(linker.attachErr, 20)
	delete(linker.partialLinks, 20)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("apply after partial-link cleanup recovers: %v", err)
	}
	if partial.attempts != 2 || len(engine.orphanLinks) != 0 {
		t.Fatalf("partial link was not cleaned on retry: attempts=%d orphans=%v", partial.attempts, engine.orphanLinks)
	}
}

func TestEngineReattachesAfterLinkRemovalFailure(t *testing.T) {
	store := newFakePolicyStore()
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	oldLink := linker.links[10]
	oldLink.removeErr = errors.New("injected detach failure")

	result, err := engine.Apply(t.Context(), testCandidate(20))
	if err != nil || result != (ApplyResult{Disposition: Committed, Epoch: 2, StateKnown: true, CleanupPending: true}) {
		t.Fatalf("remove cgroup with deferred detach: %+v, %v", result, err)
	}
	if _, exists := engine.links[10]; exists {
		t.Fatal("removed cgroup link remained eligible for reuse")
	}
	if len(engine.orphanLinks[10]) != 1 {
		t.Fatalf("orphaned links for cgroup 10 = %v, want one", engine.orphanLinks[10])
	}

	oldLink.removeErr = nil
	if _, err := engine.Apply(context.Background(), testCandidate(10)); err != nil {
		t.Fatalf("re-add cgroup after detach retry: %v", err)
	}
	if linker.links[10] == oldLink {
		t.Fatal("re-added cgroup reused a link pair that had failed to detach")
	}
	if oldLink.removed != 2 || len(engine.orphanLinks) != 0 {
		t.Fatalf("old link removal attempts=%d, remaining orphans=%v", oldLink.removed, engine.orphanLinks)
	}
}

func TestEngineCloseReleasesOrphansWithoutRetryingRemoval(t *testing.T) {
	store := newFakePolicyStore()
	linker := newFakeLinker(nil)
	engine := newEngineCore(store, linker, nil)
	store.flipErr = errors.New("flip failed")
	store.populateHook = func() { store.clearErr[1] = 1 }
	if got, err := engine.Apply(t.Context(), testCandidate(10)); !errors.Is(err, store.flipErr) || got != (ApplyResult{StateKnown: true, CleanupPending: true}) {
		t.Fatalf("failed first commit with outstanding slot cleanup = %+v, %v", got, err)
	}
	partial := &fakeLink{removeErr: errors.New("cannot remove pin")}
	linker.attachErr[20] = errors.New("attach failed")
	linker.partialLinks[20] = partial
	store.populateHook = nil
	got, err := engine.Apply(t.Context(), testCandidate(20))
	if !errors.Is(err, partial.removeErr) || !errors.Is(err, linker.attachErr[20]) || !got.CleanupPending || got.Active() {
		t.Fatalf("partial attach with outstanding link cleanup = %+v, %v", got, err)
	}
	if err := engine.Close(); err != nil || partial.removed != 1 || partial.closed != 1 {
		t.Fatalf("close retried removal or lost a handle: %+v, %v", partial, err)
	}
}

func TestEngineCloseRetriesStoreCloseFailure(t *testing.T) {
	store := newFakePolicyStore()
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	store.closeErr = errors.New("injected store close failure")
	if err := engine.Close(); err == nil || !strings.Contains(err.Error(), "store close failure") {
		t.Fatalf("first close error = %v", err)
	}
	if store.closed != 1 {
		t.Fatalf("store close attempts = %d, want 1", store.closed)
	}

	store.closeErr = nil
	if err := engine.Close(); err != nil {
		t.Fatalf("retry close: %v", err)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("idempotent close after success: %v", err)
	}
	if store.closed != 2 {
		t.Fatalf("store close attempts = %d, want 2", store.closed)
	}
}

type retryingFakeLink struct {
	attempts int
	failures int
}

type lifecycleFakeStore struct {
	*fakePolicyStore
	markErr   error
	markCalls int
	stopErr   error
	stopCalls int
}

type recordingMetadata struct {
	store *fakePolicyStore
}

func (m recordingMetadata) Lock()   { m.store.record("lock") }
func (m recordingMetadata) Unlock() { m.store.record("unlock") }
func (m recordingMetadata) Publish(epoch uint64, disposition Disposition) {
	m.store.record(disposition.String() + ":" + uintString(epoch))
}

func TestEnginePublicationBarrierAndDisposition(t *testing.T) {
	store := &lifecycleFakeStore{fakePolicyStore: newFakePolicyStore(), markErr: errors.New("status unavailable")}
	engine := newEngineCore(store, newFakeLinker(nil), nil)
	metadata := recordingMetadata{store.fakePolicyStore}
	check := func(id uint64, want ApplyResult, wantErr error, calls ...string) {
		t.Helper()
		store.calls = nil
		got, err := engine.ApplyWithMetadata(t.Context(), testCandidate(id), metadata)
		if got != want || !errors.Is(err, wantErr) || store.active.PolicyEpoch != want.Epoch {
			t.Fatalf("apply %d = %+v, %v (active %+v), want %+v, %v", id, got, err, store.active, want, wantErr)
		}
		if !slices.Equal(store.calls, calls) {
			t.Fatalf("apply %d calls = %v, want %v", id, store.calls, calls)
		}
	}
	check(10, ApplyResult{Disposition: Committed, Epoch: 1, StateKnown: true}, store.markErr,
		"clear:1", "populate:1", "lock", "flip:1", "committed:1", "unlock", "quiescent:0", "clear:0")
	check(10, ApplyResult{Disposition: Unchanged, Epoch: 1, StateKnown: true}, store.markErr,
		"lock", "unchanged:1", "unlock")
	store.markErr = nil
	check(10, ApplyResult{Disposition: Unchanged, Epoch: 1, StateKnown: true}, nil,
		"lock", "unchanged:1", "unlock")
	store.flipErr = errors.New("injected flip failure")
	check(20, ApplyResult{Disposition: NotCommitted, Epoch: 1, StateKnown: true}, store.flipErr,
		"clear:0", "populate:0", "lock", "flip:0", "unlock", "clear:0")
	if store.markCalls != 3 {
		t.Fatalf("lifecycle publications = %d, want 3", store.markCalls)
	}
}

func (s *lifecycleFakeStore) MarkEnforcing() error {
	s.markCalls++
	return s.markErr
}

func (s *lifecycleFakeStore) MarkStopping() error {
	s.stopCalls++
	s.record("stopping")
	return s.stopErr
}

func (c *retryingFakeLink) Close() error { return nil }

func (c *retryingFakeLink) Remove() error {
	c.attempts++
	if c.attempts <= c.failures {
		return errors.New("injected close failure")
	}
	return nil
}

func testPolicySet(cgroupID uint64) policy.PolicySet {
	return policy.PolicySet{
		NodeIPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		Subjects: []policy.Subject{{
			CgroupID: cgroupID,
			Isolated: policy.DirectionEgress | policy.DirectionIngress,
			PodIPs:   []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		}},
		Rules: []policy.Rule{{
			CgroupID:  cgroupID,
			Direction: policy.DirectionEgress,
			Peer:      netip.MustParsePrefix("198.51.100.0/24"),
			Protocol:  policy.ProtocolTCP,
			Port:      443,
		}},
	}
}

func slotString(slot uint32) string {
	if slot == 0 {
		return "0"
	}
	return "1"
}

func uintString(value uint64) string {
	return strconv.FormatUint(value, 10)
}

func indexOf(values []string, target string) int {
	for index, value := range values {
		if value == target {
			return index
		}
	}
	return -1
}

func testOwner(id uint64) WorkloadIdentity {
	return WorkloadIdentity{CgroupID: id, Device: 1, Path: "scope-" + uintString(id),
		PodUID: "pod-" + uintString(id), ContainerID: strings.Repeat("a", 64)}
}

func testCandidate(id uint64) Candidate {
	return testCandidateForSet(testPolicySet(id))
}

func testCandidateForSet(set policy.PolicySet) Candidate {
	owners := make(map[uint64]WorkloadIdentity)
	for _, subject := range set.Subjects {
		owners[subject.CgroupID] = testOwner(subject.CgroupID)
	}
	for _, id := range set.ClassifiedCgroups {
		owners[id] = testOwner(id)
	}
	return Candidate{Policy: set, Owners: owners}
}
