package enforcer

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/saadshabir/ZTAP/internal/policy"
)

// ErrIdentityUncertain defers a complete candidate while a committed, live
// workload cannot yet be matched to authoritative runtime and Kubernetes facts.
// It is retryable and never authorizes removal of the committed generation.
var ErrIdentityUncertain = errors.New("committed workload identity is uncertain")

// Agent status ABI constants are shared by the engine and readers of its
// stable status pin. Keep the wire values explicit because they are persisted
// in bpffs while the agent is running.
const (
	AgentStatusSchemaVersion  uint32 = 1
	AgentLifecycleStarting    uint32 = 1
	AgentLifecycleEnforcing   uint32 = 2
	AgentLifecycleStopping    uint32 = 3
	DefaultFlowEventsPinPath         = "/sys/fs/bpf/ztap/flow_events"
	DefaultAgentStatusPinPath        = "/sys/fs/bpf/ztap/agent_status"
)

// Engine applies complete, kernel-neutral policy snapshots to one node.
// Implementations own their programs, maps, links, and cleanup lifecycle.
type Engine interface {
	Apply(context.Context, Candidate) (ApplyResult, error)
	Close() error
}

// Disposition describes kernel publication independently of lifecycle errors.
type Disposition uint8

const (
	NotCommitted Disposition = iota // The proposal was not accepted by the kernel engine.
	Unchanged                       // Validated against the existing committed state.
	Committed                       // Published a new active configuration.
)

func (d Disposition) String() string {
	switch d {
	case Committed:
		return "committed"
	case Unchanged:
		return "unchanged"
	default:
		return "not_committed"
	}
}

// ApplyResult reports the outcome of one proposal. StateKnown makes Epoch and
// CleanupPending authoritative even before the first successful commit. Dry runs
// and failures before acquiring the engine lock leave StateKnown false.
type ApplyResult struct {
	Disposition    Disposition
	Epoch          uint64
	StateKnown     bool
	CleanupPending bool
}

// Active reports whether the candidate describes the active policy, even if
// publishing the controller's lifecycle status subsequently failed.
func (r ApplyResult) Active() bool {
	return r.Disposition == Committed || r.Disposition == Unchanged
}

// EpochMetadata synchronizes readers with a prepared metadata update. The
// engine holds the lock across the flip and Publish, and skips Publish on
// failure. Publish must be local and must not call back into the engine.
type EpochMetadata interface {
	sync.Locker
	Publish(epoch uint64, disposition Disposition)
}

// EngineMetricsSnapshot is the bounded, process-owned observability surface
// exposed by engines that can read their persistent kernel counters. Decision
// and drop counters are cumulative for the engine lifetime; callers may
// publish them directly as Prometheus counters.
type EngineMetricsSnapshot struct {
	ActivePolicyEpoch   uint64
	ProgramGeneration   string
	Decisions           []EngineDecisionMetric
	EventDrops          []EngineEventDropMetric
	SlotCleanupFailures uint64
	CleanupPending      bool
}

type EngineDecisionMetric struct {
	Action    string
	Direction string
	Reason    string
	Count     uint64
}

type EngineEventDropMetric struct {
	Reason string
	Count  uint64
}

// MetricsProvider is optional so dry-run and non-Linux engines can implement
// the Engine contract without pretending to have kernel counters.
type MetricsProvider interface {
	MetricsSnapshot(context.Context) (EngineMetricsSnapshot, error)
}

// ResolutionSnapshot pairs compiler input with the runtime identities observed
// in the same pass. A static Pod's API UID stays in ResolutionInput.
type ResolutionSnapshot struct {
	policy.ResolutionInput
	Owners map[uint64]WorkloadIdentity
}

// Candidate is one complete proposal. Treat its slices and owner map as
// immutable. The engine retains only normalized policy and durable owners.
type Candidate struct {
	Policy policy.PolicySet
	Owners map[uint64]WorkloadIdentity
}

// LinuxEngineOptions contains the operating-system resources required by the
// Linux eBPF engine. The caller must hold the node's agent lock before recovery
// and for the entire controller lifetime.
type LinuxEngineOptions struct {
	CgroupRoot string
	BPFFSRoot  string
	AgentEpoch uint64
	Logger     *slog.Logger
	// ObserveCheckpoint supports deterministic Linux fault injection. The
	// production agent leaves it nil; it must not change policy semantics.
	ObserveCheckpoint func(string)
	// Guard installs inherited protection on verified Kubernetes parents.
	Guard *WorkloadGuardOptions
}

// WorkloadGuardOptions is prepared from a protected node bootstrap record and
// the current process's exact runtime identity before contacting informers.
type WorkloadGuardOptions struct {
	Parents           []string
	HostNetnsCookie   uint64
	HostNetwork       []WorkloadIdentity
	BootstrapIdentity WorkloadIdentity
	APIPeers          []netip.AddrPort
}

// WorkloadIdentity is persisted before a policy commit. Path is relative to
// the configured cgroup root, so host and DaemonSet mount paths may differ.
type WorkloadIdentity struct {
	CgroupID    uint64
	Device      uint64
	PodUID      string
	ContainerID string
	Path        string
}
