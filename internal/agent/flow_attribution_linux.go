//go:build linux

package agent

import (
	"context"
	"log/slog"
	"maps"
	"sync"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/flow"
	"github.com/saadshabir/ZTAP/internal/policy"
	"github.com/saadshabir/ZTAP/internal/telemetry"
)

const flowIdentityEpochs = 8

type flowAttributingEngine struct {
	*enforcer.LinuxEngine
	history  *flowDecisionHistory
	subjects map[uint64]telemetry.PodIdentity
}

func (e flowAttributingEngine) Apply(ctx context.Context, desired enforcer.Candidate) (enforcer.ApplyResult, error) {
	metadata := flowPublication{history: e.history, subjects: e.subjects, nowNS: monotonicNowNS}
	result, err := e.ApplyWithMetadata(ctx, desired, &metadata)
	if metadata.cutoffErr != nil {
		// Logging runs only after the engine releases both locks. A clock
		// failure affects attribution, never the policy outcome.
		slog.Warn("flow attribution unavailable for active epoch", "policy_epoch", result.Epoch, "error", metadata.cutoffErr)
	}
	return result, err
}

type flowPublication struct {
	history   *flowDecisionHistory
	subjects  map[uint64]telemetry.PodIdentity
	nowNS     func() (uint64, error)
	cutoffErr error
}

func (p *flowPublication) Lock()   { p.history.mu.Lock() }
func (p *flowPublication) Unlock() { p.history.mu.Unlock() }

// All subjects in this index belong to this agent's node. The snapshot joins
// the exact Pod UID with its validated container cgroup during reconciliation.
func flowSubjects(pods []policy.ResolvedPod) map[uint64]telemetry.PodIdentity {
	subjects := make(map[uint64]telemetry.PodIdentity)
	for _, pod := range pods {
		if !pod.Local || pod.HostNetwork || pod.UID == "" {
			continue
		}
		for _, id := range pod.CgroupIDs {
			subjects[id] = telemetry.PodIdentity{UID: pod.UID, Namespace: pod.Namespace, Name: pod.Name}
		}
	}
	return subjects
}

type flowDecisionHistory struct {
	mu     sync.RWMutex
	epochs [flowIdentityEpochs]flowIdentityEpoch
	next   int
}

type flowIdentityEpoch struct {
	epoch    uint64
	valid    bool
	afterNS  uint64
	subjects map[uint64]telemetry.PodIdentity
	changes  map[uint64]flowIdentityChange
}

// Only cgroups whose attribution changed within the epoch need a second
// identity. An unchanged cgroup remains valid from the start of the epoch.
type flowIdentityChange struct {
	currentAfterNS  uint64
	previousAfterNS uint64
	previous        telemetry.PodIdentity
}

func (e *flowIdentityEpoch) updateSubjects(subjects map[uint64]telemetry.PodIdentity, cutoff uint64) {
	if e.changes == nil {
		e.changes = make(map[uint64]flowIdentityChange)
	}
	recordChange := func(id uint64, previous telemetry.PodIdentity) {
		start := e.afterNS
		if change, ok := e.changes[id]; ok {
			start = change.currentAfterNS
		}
		e.changes[id] = flowIdentityChange{currentAfterNS: cutoff, previousAfterNS: start, previous: previous}
	}
	for id, previous := range e.subjects {
		if current, ok := subjects[id]; !ok || current != previous {
			recordChange(id, previous)
		}
	}
	for id := range subjects {
		if _, ok := e.subjects[id]; !ok {
			recordChange(id, telemetry.PodIdentity{})
		}
	}
	e.subjects = subjects
}

// Publish runs under the engine-held history lock. A newly committed epoch
// includes records emitted during the flip itself.
func (p *flowPublication) Publish(epoch uint64, disposition enforcer.Disposition) {
	h, subjects := p.history, p.subjects
	latest := &h.epochs[(h.next+len(h.epochs)-1)%len(h.epochs)]
	var cutoff uint64
	if disposition == enforcer.Unchanged {
		if epoch < latest.epoch || (latest.valid && epoch == latest.epoch && maps.Equal(latest.subjects, subjects)) {
			return
		}
		// Recovery and mirror recreation can publish new Pod metadata without
		// a kernel flip. Buffered decisions predate this observation.
		cutoff, p.cutoffErr = p.nowNS()
		if p.cutoffErr != nil {
			// Without a cutoff we cannot safely assign a recreated mirror's
			// events to either identity. Leave this epoch unattributed.
			if latest.epoch == epoch {
				*latest = flowIdentityEpoch{epoch: epoch}
			}
			return
		}
		if latest.epoch == epoch {
			if latest.valid {
				latest.updateSubjects(subjects, cutoff)
			} else {
				// A clock failure invalidated this epoch. Restore its slot without
				// evicting an older epoch or reusing pre-cutoff identities.
				*latest = flowIdentityEpoch{epoch: epoch, valid: true, afterNS: cutoff, subjects: subjects}
			}
			return
		}
	} else if disposition != enforcer.Committed {
		return
	}
	h.epochs[h.next] = flowIdentityEpoch{epoch: epoch, valid: true, afterNS: cutoff, subjects: subjects}
	h.next = (h.next + 1) % len(h.epochs)
}

func (h *flowDecisionHistory) subject(event flow.FlowEvent) telemetry.PodIdentity {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, known := range h.epochs {
		if !known.valid || known.epoch != event.PolicyEpoch {
			continue
		}
		if event.KernelTimeNS <= known.afterNS {
			break
		}
		change, changed := known.changes[event.CgroupID]
		if !changed || event.KernelTimeNS > change.currentAfterNS {
			return known.subjects[event.CgroupID]
		}
		if event.KernelTimeNS > change.previousAfterNS {
			return change.previous
		}
		break
	}
	return telemetry.PodIdentity{}
}
