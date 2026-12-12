//go:build linux

package cli

import (
	"context"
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

func (e flowAttributingEngine) Apply(ctx context.Context, desired enforcer.Candidate) error {
	return e.ApplyWithPolicyEpoch(ctx, desired, func(epoch uint64, flip func() error) error {
		return e.history.publish(epoch, flip, e.subjects)
	})
}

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

func (h *flowDecisionHistory) publish(epoch uint64, flip func() error, subjects map[uint64]telemetry.PodIdentity) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	latest := &h.epochs[(h.next+len(h.epochs)-1)%len(h.epochs)]
	var cutoff uint64
	if flip != nil {
		// Ring records bearing the new epoch can arrive during the syscall.
		// Hold only the attribution lock across the flip and publication.
		if err := flip(); err != nil {
			return err
		}
	} else {
		if latest.valid && (epoch < latest.epoch || (epoch == latest.epoch && maps.Equal(latest.subjects, subjects))) {
			return nil
		}
		// Recovery and mirror recreation can publish new Pod metadata without
		// a kernel flip. Buffered decisions predate this observation.
		var err error
		cutoff, err = monotonicNowNS()
		if err != nil {
			return nil
		}
		if latest.valid && latest.epoch == epoch {
			latest.updateSubjects(subjects, cutoff)
			return nil
		}
	}
	h.epochs[h.next] = flowIdentityEpoch{epoch: epoch, valid: true, afterNS: cutoff, subjects: subjects}
	h.next = (h.next + 1) % len(h.epochs)
	return nil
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
