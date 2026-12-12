package enforcer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"
)

const slotQuiescenceTimeout = 5 * time.Second

type activeConfiguration struct {
	Slot        uint32
	PolicyEpoch uint64
}

type enginePolicyStore interface {
	ValidateCandidate(context.Context, Candidate) error
	MarkEnforcing() error
	MarkStopping() error
	ClearSlot(uint32) error
	// PopulateSlot accepts a normalized snapshot encoded for slot zero.
	PopulateSlot(context.Context, uint32, encodedPolicySet, map[uint64]WorkloadIdentity) error
	// Flip returns an error only if the previous configuration is still active.
	Flip(activeConfiguration) error
	WaitQuiescent(context.Context, uint32) error
	Close() error
}

type subjectLink interface {
	Close() error  // Release only local descriptors, preserving pins.
	Remove() error // Intentionally remove a candidate or obsolete attachment.
}

type subjectLinker interface {
	Attach(context.Context, WorkloadIdentity) (subjectLink, error)
}

type engineCore struct {
	mu                  sync.Mutex
	store               enginePolicyStore
	linker              subjectLinker
	logger              *slog.Logger
	active              activeConfiguration
	applied             encodedPolicySet
	hasApplied          bool
	links               map[uint64]subjectLink
	orphanLinks         map[uint64][]subjectLink
	pendingCleanup      *uint32
	slotCleanupFailures uint64
	closed              bool
	storeClosed         bool
}

func newEngineCore(store enginePolicyStore, linker subjectLinker, logger *slog.Logger) *engineCore {
	if logger == nil {
		logger = slog.Default()
	}
	return &engineCore{
		store:       store,
		linker:      linker,
		logger:      logger,
		links:       make(map[uint64]subjectLink),
		orphanLinks: make(map[uint64][]subjectLink),
		active:      activeConfiguration{Slot: 0, PolicyEpoch: 0},
	}
}

// ClassifiedCgroups returns the cgroup IDs in the committed workload_class slot.
func (e *engineCore) ClassifiedCgroups() []uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	ids := make([]uint64, len(e.applied.Classified))
	for i, key := range e.applied.Classified {
		ids[i] = key.CgroupID
	}
	return ids
}

func (e *engineCore) Apply(ctx context.Context, desired Candidate) (ApplyResult, error) {
	return e.ApplyWithMetadata(ctx, desired, nil)
}

// ApplyWithMetadata serializes metadata readers with policy publication. Only
// the engine can attempt a flip or decide whether rollback is still safe.
func (e *engineCore) ApplyWithMetadata(ctx context.Context, desired Candidate, metadata EpochMetadata) (ApplyResult, error) {
	if ctx == nil {
		return ApplyResult{}, errors.New("apply context is nil")
	}
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	if err := lockEngineMutex(ctx, &e.mu); err != nil {
		return ApplyResult{}, err
	}
	defer e.mu.Unlock()

	disposition, err := e.applyLocked(ctx, desired, metadata)
	return ApplyResult{
		Disposition:    disposition,
		Epoch:          e.active.PolicyEpoch,
		StateKnown:     true,
		CleanupPending: e.cleanupPending(),
	}, err
}

func (e *engineCore) cleanupPending() bool {
	return e.pendingCleanup != nil || len(e.orphanLinks) != 0
}

func (e *engineCore) applyLocked(ctx context.Context, desired Candidate, metadata EpochMetadata) (Disposition, error) {
	if e.closed {
		return NotCommitted, errors.New("eBPF engine is closed")
	}
	// Normalize once for comparison and population. Slot zero keeps equality
	// independent of the active slot, including after recovery.
	encoded, err := encodePolicySet(0, desired.Policy)
	if err != nil {
		return NotCommitted, err
	}
	// Identity uncertainty rejects even a no-op. A synchronized informer
	// cache may still omit a live container.
	if err := e.store.ValidateCandidate(ctx, desired); err != nil {
		return NotCommitted, fmt.Errorf("preserve committed enforcement: %w", err)
	}
	if e.active.Slot > 1 {
		return NotCommitted, fmt.Errorf("invalid active policy slot %d", e.active.Slot)
	}
	if err := e.reclaimPendingSlot(ctx, 1-e.active.Slot); err != nil {
		return NotCommitted, err
	}
	if err := e.retryOrphanLinks(); err != nil {
		return NotCommitted, fmt.Errorf("retry cleanup of candidate cgroup links: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return NotCommitted, err
	}
	if e.hasApplied && equalEncodedPolicySets(e.applied, encoded) {
		e.removeObsoleteLinks(encoded.Subjects)
		if metadata != nil {
			metadata.Lock()
			metadata.Publish(e.active.PolicyEpoch, Unchanged)
			metadata.Unlock()
		}
		return Unchanged, e.markEnforcing()
	}
	if e.active.PolicyEpoch == math.MaxUint64 {
		return NotCommitted, errors.New("policy epoch exhausted")
	}

	candidate := activeConfiguration{
		Slot:        1 - e.active.Slot,
		PolicyEpoch: e.active.PolicyEpoch + 1,
	}
	if err := e.store.ClearSlot(candidate.Slot); err != nil {
		e.slotCleanupFailures++
		e.pendingCleanup = slotPointer(candidate.Slot)
		return NotCommitted, fmt.Errorf("clear inactive policy slot %d: %w", candidate.Slot, err)
	}
	if err := ctx.Err(); err != nil {
		return NotCommitted, err
	}
	newLinks, err := e.prepareCandidate(ctx, candidate.Slot, encoded, desired.Owners)
	if err != nil {
		return NotCommitted, e.rollbackCandidate(candidate.Slot, newLinks, err)
	}
	if err := e.commit(ctx, candidate, metadata); err != nil {
		return NotCommitted, e.rollbackCandidate(candidate.Slot, newLinks,
			fmt.Errorf("commit active slot %d at epoch %d: %w", candidate.Slot, candidate.PolicyEpoch, err))
	}
	e.observeCheckpoint("active-config-committed")

	old := e.active
	e.active = candidate
	e.applied = encoded
	e.hasApplied = true
	// Cache the committed contents even if lifecycle publication fails. A retry
	// must publish readiness without invalidating established reply state.
	statusErr := e.markEnforcing()
	for cgroupID, link := range newLinks {
		e.links[cgroupID] = link
	}
	e.removeObsoleteLinks(encoded.Subjects)
	e.reclaimCommittedSlot(old.Slot)
	return Committed, statusErr
}

// prepareCandidate returns all new handles, including partial attachments,
// so every failure before publication follows the same rollback path.
func (e *engineCore) prepareCandidate(ctx context.Context, slot uint32, encoded encodedPolicySet, owners map[uint64]WorkloadIdentity) (map[uint64]subjectLink, error) {
	if err := e.store.PopulateSlot(ctx, slot, encoded, owners); err != nil {
		return nil, fmt.Errorf("populate inactive policy slot %d: %w", slot, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e.observeCheckpoint("inactive-slot-populated")

	newLinks := make(map[uint64]subjectLink)
	for _, subject := range encoded.Subjects {
		id := subject.Key.CgroupID
		if _, exists := e.links[id]; exists {
			continue
		}
		if err := ctx.Err(); err != nil {
			return newLinks, err
		}
		link, err := e.linker.Attach(ctx, owners[id])
		if link != nil {
			newLinks[id] = link
		}
		if err != nil {
			return newLinks, fmt.Errorf("attach policy programs to cgroup %d: %w", id, err)
		}
		if link == nil {
			return newLinks, fmt.Errorf("attach policy programs to cgroup %d: linker returned no link", id)
		}
	}
	if err := ctx.Err(); err != nil {
		return newLinks, err
	}
	e.observeCheckpoint("candidate-links-pinned")
	return newLinks, nil
}

// A new-epoch flow can arrive during Flip. Hold the reader barrier only
// through the flip and metadata install, never through status or reclamation.
// An error from this method always means the active configuration is intact.
func (e *engineCore) commit(ctx context.Context, candidate activeConfiguration, metadata EpochMetadata) error {
	if metadata != nil {
		metadata.Lock()
		defer metadata.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := e.store.Flip(candidate); err != nil {
		return err
	}
	if metadata != nil {
		metadata.Publish(candidate.PolicyEpoch, Committed)
	}
	return nil
}

func equalEncodedPolicySets(a, b encodedPolicySet) bool {
	return slices.Equal(a.Subjects, b.Subjects) && slices.Equal(a.Nodes, b.Nodes) &&
		slices.Equal(a.Self, b.Self) && slices.Equal(a.Rules, b.Rules) && slices.Equal(a.Classified, b.Classified)
}

func (e *engineCore) markEnforcing() error {
	if err := e.store.MarkEnforcing(); err != nil {
		return fmt.Errorf("publish enforcing lifecycle status: %w", err)
	}
	return nil
}

func (e *engineCore) observeCheckpoint(name string) {
	if observer, ok := e.store.(interface{ ObserveCheckpoint(string) }); ok {
		observer.ObserveCheckpoint(name)
	}
}

func lockEngineMutex(ctx context.Context, mu *sync.Mutex) error {
	if mu == nil {
		return errors.New("engine mutex is nil")
	}
	if mu.TryLock() {
		return nil
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if mu.TryLock() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (e *engineCore) reclaimPendingSlot(ctx context.Context, candidateSlot uint32) error {
	if e.pendingCleanup == nil {
		return nil
	}
	if *e.pendingCleanup != candidateSlot {
		return fmt.Errorf("pending cleanup for policy slot %d conflicts with candidate slot %d", *e.pendingCleanup, candidateSlot)
	}
	if err := e.store.WaitQuiescent(ctx, candidateSlot); err != nil {
		e.slotCleanupFailures++
		return fmt.Errorf("wait for packet readers before reusing policy slot %d: %w", candidateSlot, err)
	}
	if err := e.store.ClearSlot(candidateSlot); err != nil {
		e.slotCleanupFailures++
		return fmt.Errorf("retry cleanup of policy slot %d: %w", candidateSlot, err)
	}
	e.pendingCleanup = nil
	return nil
}

func (e *engineCore) rollbackCandidate(slot uint32, newLinks map[uint64]subjectLink, cause error) error {
	var rollbackErrors []error
	for cgroupID, link := range newLinks {
		if err := link.Remove(); err != nil {
			// Keep ownership separately from active links. A failed candidate may
			// have only one direction attached and must never be reused as active.
			e.orphanLinks[cgroupID] = append(e.orphanLinks[cgroupID], link)
			rollbackErrors = append(rollbackErrors, fmt.Errorf("remove candidate link for cgroup %d: %w", cgroupID, err))
		}
	}
	if err := e.store.ClearSlot(slot); err != nil {
		e.slotCleanupFailures++
		e.pendingCleanup = slotPointer(slot)
		rollbackErrors = append(rollbackErrors, fmt.Errorf("clear candidate slot %d: %w", slot, err))
	}
	return errors.Join(append([]error{cause}, rollbackErrors...)...)
}

func (e *engineCore) retryOrphanLinks() error {
	var closeErrors []error
	for cgroupID, links := range e.orphanLinks {
		remaining := links[:0]
		for _, link := range links {
			if err := link.Remove(); err != nil {
				remaining = append(remaining, link)
				closeErrors = append(closeErrors, fmt.Errorf("remove candidate link for cgroup %d: %w", cgroupID, err))
			}
		}
		if len(remaining) == 0 {
			delete(e.orphanLinks, cgroupID)
		} else {
			e.orphanLinks[cgroupID] = remaining
		}
	}
	return errors.Join(closeErrors...)
}

func (e *engineCore) removeObsoleteLinks(subjects []encodedSubjectState) {
	desired := make(map[uint64]struct{}, len(subjects))
	for _, subject := range subjects {
		desired[subject.Key.CgroupID] = struct{}{}
	}
	for cgroupID, link := range e.links {
		if _, keep := desired[cgroupID]; keep {
			continue
		}
		if err := link.Remove(); err != nil {
			e.logger.Warn("failed to detach removed subject cgroup", "cgroup_id", cgroupID, "error", err)
			// The committed policy no longer selects this cgroup. Keep any
			// partially detached link separate so a future Apply retries it
			// before attaching a fresh pair for the same cgroup.
			e.orphanLinks[cgroupID] = append(e.orphanLinks[cgroupID], link)
		}
		delete(e.links, cgroupID)
	}
}

func (e *engineCore) reclaimCommittedSlot(slot uint32) {
	ctx, cancel := context.WithTimeout(context.Background(), slotQuiescenceTimeout)
	defer cancel()
	if err := e.store.WaitQuiescent(ctx, slot); err != nil {
		e.pendingCleanup = slotPointer(slot)
		e.slotCleanupFailures++
		e.logger.Warn("policy slot cleanup deferred until packet readers quiesce", "slot", slot, "error", err)
		return
	}
	e.observeCheckpoint("retired-slot-cleanup-started")
	if err := e.store.ClearSlot(slot); err != nil {
		e.pendingCleanup = slotPointer(slot)
		e.slotCleanupFailures++
		e.logger.Warn("policy slot cleanup failed; it will be retried before the next apply", "slot", slot, "error", err)
		return
	}
	e.observeCheckpoint("retired-slot-cleared")
	e.pendingCleanup = nil
}

func (e *engineCore) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true

	var closeErrors []error
	if !e.storeClosed {
		// Pinned enforcement survives release of every local descriptor.
		if err := e.store.MarkStopping(); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("publish stopping lifecycle status: %w", err))
		}
	}
	for cgroupID, link := range e.links {
		if err := link.Close(); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("close cgroup %d links: %w", cgroupID, err))
			continue
		}
		delete(e.links, cgroupID)
	}
	for cgroupID, links := range e.orphanLinks {
		remaining := links[:0]
		for _, link := range links {
			if err := link.Close(); err != nil {
				remaining = append(remaining, link)
				closeErrors = append(closeErrors, fmt.Errorf("close candidate cgroup %d link: %w", cgroupID, err))
			}
		}
		if len(remaining) == 0 {
			delete(e.orphanLinks, cgroupID)
		} else {
			e.orphanLinks[cgroupID] = remaining
		}
	}
	// Keep the collection alive when any attachment is still owned. A later
	// Close call can retry local handle closure before releasing the programs and maps.
	if len(e.links) == 0 && len(e.orphanLinks) == 0 && !e.storeClosed {
		if err := e.store.Close(); err != nil {
			closeErrors = append(closeErrors, err)
		} else {
			e.storeClosed = true
		}
	}
	return errors.Join(closeErrors...)
}

func (e *engineCore) recover(active activeConfiguration, encoded encodedPolicySet, links map[uint64]subjectLink) error {
	if active.Slot > 1 {
		return fmt.Errorf("invalid recovered policy slot %d", active.Slot)
	}
	for _, subject := range encoded.Subjects {
		if links[subject.Key.CgroupID] == nil {
			return fmt.Errorf("committed cgroup %d has no verified directional links", subject.Key.CgroupID)
		}
	}
	e.active = active
	e.applied = encoded
	e.hasApplied = active.PolicyEpoch != 0
	e.links = links
	// Even an apparently empty retired slot may have readers from a crash
	// immediately following a flip. Never reset its packet-reader counters.
	e.pendingCleanup = slotPointer(1 - active.Slot)
	return nil
}

func slotPointer(slot uint32) *uint32 {
	return &slot
}
