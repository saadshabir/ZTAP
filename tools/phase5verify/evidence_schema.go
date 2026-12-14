package main

import (
	"github.com/saadshabir/ZTAP/internal/measurement"
)

const (
	referenceSubjects    = 250
	referencePolicies    = 25
	referenceRules       = 2500
	referenceCPUs        = 2
	repeatedSamples      = 3
	flowRate             = 1000
	flowSeconds          = 60
	flowMaxSeconds       = flowSeconds + 5
	packetRoundTrips     = 10_000
	packetTCPBytes       = 8 << 30
	applyBudgetMS        = 2000
	latencyBudgetUS      = 10
	throughputBudget     = 10
	activationBudget     = 3000
	reconcileBudget      = 2000
	eventBudget          = 3000
	cpuBudgetCores       = 0.10
	rssBudgetMiB         = 200
	maxEvidenceJSONDepth = 128
	maxHostedYAMLDepth   = 128
	maxEnvironmentBytes  = 1 << 20
	hostedAgentNamespace = "ztap-system"
)

var referenceMapMemoryStages = [...]string{
	"before_warmup",
	"after_warmup",
	"after_apply_1",
	"after_apply_2",
	"after_apply_3",
}

type phase5JSONArtifactSpec struct {
	name    string
	mode    string
	fixture string
	read    func(string) (measurement.Metadata, string, error)
}

func artifact[T interface{ Provenance() measurement.Metadata }](name, mode, fixture string, validate func(T) error, kernel func(T) string) phase5JSONArtifactSpec {
	return phase5JSONArtifactSpec{name: name, mode: mode, fixture: fixture, read: func(path string) (measurement.Metadata, string, error) {
		var record T
		if err := readEvidence(path, &record); err != nil {
			return measurement.Metadata{}, "", err
		}
		var release string
		if kernel != nil {
			release = kernel(record)
		}
		return record.Provenance(), release, validate(record)
	}}
}

var phase5JSONArtifactSpecs = [...]phase5JSONArtifactSpec{
	artifact("phase5-performance.json", "warm-changing-apply", "reference-v1", validateReference, nil),
	artifact("phase5-flow.json", "flow-accounting", "reference-v1", validateFlow, nil),
	artifact("phase5-packet.json", "packet-detached-attached", "reference-v1", validatePacket, nil),
	artifact("phase5-agent.json", "agent-startup", "reference-v1", validateActivation, func(e activationEvidence) string { return e.KernelRelease }),
	artifact("phase5-agent-reconcile.json", "synchronized-reconcile", "reference-v1", validateReconciliation, func(e reconciliationEvidence) string { return e.KernelRelease }),
	artifact("phase5-agent-event.json", "policy-event", "reference-v1", validateEvent, func(e eventEvidence) string { return e.KernelRelease }),
	artifact("phase5-agent-pod-start.json", "pod-classification", "reference-v1", validatePodStart, func(e podStartEvidence) string { return e.KernelRelease }),
	artifact("phase5-agent-restart.json", "sigterm-continuity", "continuity-v1", validateRestart, func(e restartEvidence) string { return e.KernelRelease }),
	artifact("phase5-agent-crash.json", "sigkill-continuity", "continuity-v1", validateCrash, func(e crashEvidence) string { return e.KernelRelease }),
	artifact("phase5-agent-resource.json", "quiet-agent", "reference-v1", validateResource, func(e resourceEvidence) string { return e.KernelRelease }),
}

var phase5EnvironmentKeys = map[string]struct{}{
	"environment_schema":     {},
	"environment_mode":       {},
	"timestamp_utc":          {},
	"phase5_run_id":          {},
	"migration_ci_run_id":    {},
	"commit":                 {},
	"ref":                    {},
	"workflow_run_id":        {},
	"workflow_event":         {},
	"workflow_path":          {},
	"migration_ci_workflow":  {},
	"migration_ci_event":     {},
	"migration_ci_branch":    {},
	"go_version":             {},
	"goos":                   {},
	"goarch":                 {},
	"nproc":                  {},
	"allowed_cpu_list":       {},
	"reference_cpu_set":      {},
	"reference_nproc":        {},
	"reference_gomaxprocs":   {},
	"getconf_clk_tck":        {},
	"uname":                  {},
	"cgroup2":                {},
	"bpffs":                  {},
	"cgroup_mount_root":      {},
	"cgroup_mount_point":     {},
	"cgroup_membership_path": {},
	"cgroup_process_path":    {},
	"cpu_max_status":         {},
	"cpu_max_path":           {},
	"cpu_max":                {},
	"cpu_max_hierarchy_json": {},
	"capture_errors_json":    {},
}

var hostedResourceEvidenceKeys = map[string]struct{}{
	"agent_namespace":                       {},
	"agent_pod":                             {},
	"budget_result":                         {},
	"container_id":                          {},
	"cpu_budget_cores":                      {},
	"cgroup_path":                           {},
	"max_cpu_cores":                         {},
	"max_memory_current_mib":                {},
	"memory_current_budget_mib":             {},
	"memory_peak_sample_interval_ms":        {},
	"memory_metric":                         {},
	"observed_fixture_pods":                 {},
	"observed_fixture_policies":             {},
	"quiet_settle_seconds":                  {},
	"reference_cpu_max":                     {},
	"reference_fixture_active_policy_epoch": {},
	"reference_fixture_compiled_rules":      {},
	"reference_fixture_enforced_cgroups":    {},
	"reference_fixture_agent_enforcing":     {},
	"reference_fixture_status":              {},
	"reference_total_compiled_rules":        {},
	"reference_total_enforced_cgroups":      {},
	"retained_smoke_client_cgroups":         {},
	"retained_smoke_client_rules":           {},
	"sample":                                {},
	"sample_interval_seconds":               {},
	"samples":                               {},
	"scope":                                 {},
}

var hostedRollingEvidenceKeys = map[string]struct{}{
	"baseline_selected_smoke_client": {},
	"fail_open_end_ns":               {},
	"fail_open_interval_ms":          {},
	"fail_open_start_ns":             {},
	"old_node":                       {},
	"old_namespace":                  {},
	"old_pod":                        {},
	"old_ready":                      {},
	"old_uid":                        {},
	"replacement_created_at":         {},
	"replacement_node":               {},
	"replacement_namespace":          {},
	"replacement_observed_ns":        {},
	"replacement_pod":                {},
	"replacement_ready":              {},
	"replacement_uid":                {},
	"rollout_started_ns":             {},
	"smoke_client_node":              {},
}

var hostedRepeatedEvidenceKeys = map[string]struct{}{
	"sample": {},
}

var referenceMapMemoryShape = []mapMemoryEvidence{
	{Name: "active_config", Type: "ArrayOfMaps", MaxEntries: 1, KeySize: 4, ValueSize: 4, CapacityBounded: true},
	{Name: "agent_status", Type: "Array", MaxEntries: 1, KeySize: 4, ValueSize: 24, CapacityBounded: true},
	{Name: "attached_cgroup", Type: "CGroupStorage", KeySize: 16, ValueSize: 8},
	{Name: "conn_state", Type: "LRUHash", MaxEntries: 65536, KeySize: 32, ValueSize: 16, CapacityBounded: true},
	{Name: "decision_counts", Type: "PerCPUArray", MaxEntries: 48, KeySize: 4, ValueSize: 8, CapacityBounded: true},
	{Name: "decision_epoch_counts", Type: "LRUCPUHash", MaxEntries: 4096, KeySize: 16, ValueSize: 8, CapacityBounded: true},
	{Name: "event_drop_epoch_counts", Type: "LRUCPUHash", MaxEntries: 1024, KeySize: 16, ValueSize: 8, CapacityBounded: true},
	{Name: "event_drops", Type: "PerCPUArray", MaxEntries: 2, KeySize: 4, ValueSize: 8, CapacityBounded: true},
	{Name: "event_limiter", Type: "PerCPUArray", MaxEntries: 1, KeySize: 4, ValueSize: 16, CapacityBounded: true},
	{Name: "flow_events", Type: "RingBuf", MaxEntries: 1 << 20, CapacityBounded: true},
	{Name: "in_flight", Type: "PerCPUArray", MaxEntries: 2, KeySize: 4, ValueSize: 8, CapacityBounded: true},
	{Name: "node_bypass", Type: "Hash", MaxEntries: 32768, KeySize: 8, ValueSize: 1, CapacityBounded: true},
	{Name: "policy_rules", Type: "LPMTrie", MaxEntries: 32768, KeySize: 24, ValueSize: 1, CapacityBounded: true},
	{Name: "self_bypass", Type: "Hash", MaxEntries: 32768, KeySize: 16, ValueSize: 1, CapacityBounded: true},
	{Name: "subject_state", Type: "Hash", MaxEntries: 32768, KeySize: 16, ValueSize: 8, CapacityBounded: true},
}

type referenceEvidence = measurement.ReferenceEvidence
type mapMemoryEvidence = measurement.MapMemoryEvidence
type mapMemorySnapshot = measurement.MapMemorySnapshot
type flowEvidence = measurement.FlowEvidence
type packetEvidence = measurement.PacketEvidence
type activationEvidence = measurement.ActivationEvidence
type reconciliationEvidence = measurement.ReconciliationEvidence
type eventEvidence = measurement.EventEvidence
type podStartEvidence = measurement.PodStartEvidence
type restartEvidence = measurement.RestartEvidence
type crashEvidence = measurement.CrashEvidence
type resourceEvidence = measurement.ResourceEvidence

type phase5EvidenceEnvironment struct {
	Artifact  string
	RunID     string
	GoVersion string
	GOOS      string
	GOARCH    string
	CPUs      int
}

type phase5AgentProvenance struct {
	Artifact      string
	KernelRelease string
}
