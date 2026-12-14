// Package measurement defines the wire records shared by Linux probes and
// offline verification. The offline verifier owns its acceptance rules.
package measurement

import "github.com/saadshabir/ZTAP/internal/restartproof"

type Header struct {
	Version  int    `json:"version"`
	Revision string `json:"revision"`
	Fixture  string `json:"fixture"`
	Mode     string `json:"mode"`
}

type ExportSamples struct {
	Records      int       `json:"records_per_sample"`
	Received     []int64   `json:"received_records"`
	Acknowledged []int64   `json:"acknowledged_records"`
	ConvertMS    []float64 `json:"conversion_ms"`
	ExportMS     []float64 `json:"conversion_and_otlp_ms"`
}

type GuardPacketSamples struct {
	Latency []float64 `json:"udp_p99_us"`
	TCP     []float64 `json:"tcp_mbps"`
}

type GuardSamples struct {
	Identical []float64 `json:"guarded_identical_apply_ms"`
	Cold      []float64 `json:"guarded_cold_install_ms"`
	Recovery  []float64 `json:"guarded_recovery_ms"`
}

type Metadata struct {
	Measurement  *Header `json:"measurement,omitempty"`
	TimestampUTC string  `json:"timestamp_utc"`
	RunID        string  `json:"run_id"`
	GoVersion    string  `json:"go_version"`
	GOOS         string  `json:"goos"`
	GOARCH       string  `json:"goarch"`
	CPUs         int     `json:"cpus"`
	Subjects     int     `json:"subjects"`
	Policies     int     `json:"policies"`
	Rules        int     `json:"rules"`
}

func (m Metadata) Provenance() Metadata { return m }

type ReferenceEvidence struct {
	Metadata
	Guard            *GuardSamples       `json:"guard,omitempty"`
	ApplySamplesMS   []float64           `json:"apply_samples_ms"`
	ApplyP95MS       float64             `json:"apply_p95_ms"`
	ApplyBudgetMS    float64             `json:"apply_budget_ms"`
	KernelPathScope  string              `json:"kernel_path_scope,omitempty"`
	MapMemory        []MapMemoryEvidence `json:"map_memory"`
	MapMemorySamples int                 `json:"map_memory_samples"`
	MapMemoryHistory []MapMemorySnapshot `json:"map_memory_history"`
	MapMemoryStable  bool                `json:"map_memory_stable"`
}

type MapMemoryEvidence struct {
	Name                    string `json:"name"`
	Type                    string `json:"type"`
	MaxEntries              uint32 `json:"max_entries"`
	KeySize                 uint32 `json:"key_size"`
	ValueSize               uint32 `json:"value_size"`
	CapacityBounded         bool   `json:"capacity_bounded"`
	CalculatedCapacityBytes uint64 `json:"calculated_capacity_bytes"`
	ObservedMemlockBytes    uint64 `json:"observed_memlock_bytes"`
	MemlockAvailable        bool   `json:"memlock_available"`
}

type MapMemorySnapshot struct {
	Stage string              `json:"stage"`
	Maps  []MapMemoryEvidence `json:"maps"`
}

type FlowEvidence struct {
	Replay *ExportSamples `json:"otlp_loopback,omitempty"`
	Metadata
	RequestedRate      int     `json:"requested_decisions_per_second"`
	TrafficPattern     string  `json:"traffic_pattern,omitempty"`
	DurationSeconds    float64 `json:"duration_seconds"`
	Decisions          uint64  `json:"decisions"`
	DeliveredEvents    uint64  `json:"delivered_events"`
	RateLimitedEvents  uint64  `json:"rate_limited_events"`
	RingFullEvents     uint64  `json:"ring_full_events"`
	AccountingTotal    uint64  `json:"accounting_total"`
	AccountingBalanced bool    `json:"accounting_balanced"`
	Scope              string  `json:"scope,omitempty"`
}

type PacketEvidence struct {
	Guarded *GuardPacketSamples `json:"guarded_packet,omitempty"`
	Metadata
	Samples                 int       `json:"samples"`
	RoundTripsPerSample     int       `json:"round_trips_per_sample"`
	TCPBytesPerSample       int       `json:"tcp_bytes_per_sample"`
	BaselineLatencyP99US    []float64 `json:"baseline_latency_p99_us"`
	EnforcedLatencyP99US    []float64 `json:"enforced_latency_p99_us"`
	LatencyDeltaP99US       float64   `json:"latency_delta_p99_us"`
	LatencyBudgetUS         float64   `json:"latency_budget_us"`
	BaselineTCPMbps         []float64 `json:"baseline_tcp_mbps"`
	EnforcedTCPMbps         []float64 `json:"enforced_tcp_mbps"`
	MaxThroughputRegression float64   `json:"max_throughput_regression_percent"`
	ThroughputBudgetPercent float64   `json:"throughput_budget_percent"`
	Scope                   string    `json:"scope,omitempty"`
}

type ActivationEvidence struct {
	Metadata
	KernelRelease string    `json:"kernel_release"`
	CgroupRoot    string    `json:"cgroup_root"`
	BPFFSRoot     string    `json:"bpffs_root"`
	ActivationMS  []float64 `json:"activation_samples_ms"`
	ActivationP95 float64   `json:"activation_p95_ms"`
	BudgetMS      float64   `json:"activation_budget_ms"`
	Scope         string    `json:"scope,omitempty"`
}

type ReconciliationEvidence struct {
	Metadata
	KernelRelease string    `json:"kernel_release"`
	Samples       int       `json:"samples"`
	ReconcileMS   []float64 `json:"reconcile_samples_ms"`
	ReconcileP95  float64   `json:"reconcile_p95_ms"`
	BudgetMS      float64   `json:"reconcile_budget_ms"`
	Scope         string    `json:"scope,omitempty"`
}

type EventEvidence struct {
	Metadata
	KernelRelease string    `json:"kernel_release"`
	EventMS       []float64 `json:"event_samples_ms"`
	EventP95      float64   `json:"event_p95_ms"`
	BudgetMS      float64   `json:"event_budget_ms"`
	Scope         string    `json:"scope,omitempty"`
}

type PodStartEvidence struct {
	Metadata
	KernelRelease          string    `json:"kernel_release"`
	Samples                int       `json:"samples"`
	InitialClassifications int       `json:"initial_classifications"`
	PodStart               []float64 `json:"pod_start_classification_samples_ms"`
	PodStartP95            float64   `json:"pod_start_classification_p95_ms"`
	Scope                  string    `json:"scope,omitempty"`
}

type RestartEvidence struct {
	Metadata
	SchemaVersion int                   `json:"schema_version,omitempty"`
	Continuity    []restartproof.Sample `json:"continuity_samples,omitempty"`
	KernelRelease string                `json:"kernel_release"`
	RestartMS     []float64             `json:"restart_samples_ms,omitempty"`
	RestartP95    float64               `json:"restart_p95_ms,omitempty"`
	Scope         string                `json:"scope,omitempty"`
}

type CrashEvidence struct {
	Metadata
	SchemaVersion int                   `json:"schema_version,omitempty"`
	Continuity    []restartproof.Sample `json:"continuity_samples,omitempty"`
	KernelRelease string                `json:"kernel_release"`
	Samples       int                   `json:"samples"`
	CrashGapMS    []float64             `json:"crash_fail_open_samples_ms,omitempty"`
	CrashGapP95   float64               `json:"crash_fail_open_p95_ms,omitempty"`
	Scope         string                `json:"scope,omitempty"`
}

type ResourceEvidence struct {
	Metadata
	KernelRelease  string    `json:"kernel_release"`
	Samples        int       `json:"samples"`
	QuietSeconds   int       `json:"quiet_seconds"`
	ClockTicks     int64     `json:"process_clock_ticks_per_second"`
	CPUCoreSamples []float64 `json:"cpu_core_samples"`
	RSSMiBSamples  []float64 `json:"rss_mib_samples"`
	MaxCPUCore     float64   `json:"max_cpu_cores"`
	MaxRSSMiB      float64   `json:"max_rss_mib"`
	CPUBudgetCores float64   `json:"cpu_budget_cores"`
	RSSBudgetMiB   float64   `json:"rss_budget_mib"`
	Scope          string    `json:"scope,omitempty"`
}
