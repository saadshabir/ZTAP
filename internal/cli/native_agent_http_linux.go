//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/policy"
)

type nativeAgentHTTP struct {
	server              *http.Server
	registry            *prometheus.Registry
	listener            net.Listener
	errors              chan error
	stateMu             sync.RWMutex
	ready               bool
	enforcing           bool
	reason              string
	readyMetric         prometheus.Gauge
	enforcingMetric     prometheus.Gauge
	networkPolicies     *prometheus.GaugeVec
	reconciliations     *prometheus.CounterVec
	dispositions        *prometheus.CounterVec
	cleanupPending      prometheus.Gauge
	reconcileDuration   prometheus.Histogram
	compiledRules       prometheus.Gauge
	enforcedCgroups     prometheus.Gauge
	quarantinedCgroups  prometheus.Gauge
	unresolvedRunning   prometheus.Gauge
	classificationDelay prometheus.Histogram
	activePolicyEpoch   prometheus.Gauge
	programGeneration   *prometheus.GaugeVec
	lastReconciliation  prometheus.Gauge
	lastGeneration      string
	packetDecisions     *prometheus.CounterVec
	flowDrops           *prometheus.CounterVec
	slotCleanupFailures prometheus.Counter
	engineMetricsMu     sync.Mutex
	engineMetrics       enforcer.MetricsProvider
	lastDecisions       map[string]uint64
	lastDrops           map[string]uint64
	lastCleanupFailures uint64
	// A pending sample retains its commit time. Zero means no sample is due.
	classifiedCgroups map[uint64]time.Time
}

type nativeAgentHealthResponse struct {
	Status    string `json:"status"`
	Version   string `json:"version,omitempty"`
	Ready     bool   `json:"ready,omitempty"`
	Enforcing bool   `json:"enforcing,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func startNativeAgentHTTPWithListener(listen string, supplied net.Listener) (*nativeAgentHTTP, error) {
	if strings.TrimSpace(listen) == "" {
		listen = ":9090"
	}
	listener := supplied
	if listener == nil {
		var err error
		listener, err = net.Listen("tcp", listen)
		if err != nil {
			return nil, fmt.Errorf("listen for native agent status on %q: %w", listen, err)
		}
	}
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	registry.MustRegister(collectors.NewGoCollector())
	agent := &nativeAgentHTTP{
		registry:            registry,
		listener:            listener,
		errors:              make(chan error, 1),
		reason:              "starting",
		readyMetric:         prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_agent_ready", Help: "Whether the native agent is ready to serve policy state"}),
		enforcingMetric:     prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_agent_enforcing", Help: "Whether the native agent has active eBPF enforcement"}),
		networkPolicies:     prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "ztap_network_policies", Help: "Observed native NetworkPolicies by bounded reconciliation state"}, []string{"state"}),
		reconciliations:     prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ztap_policy_reconciliations_total", Help: "Native policy reconciliation attempts by result"}, []string{"result"}),
		dispositions:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ztap_policy_reconciliation_dispositions_total", Help: "Kernel publication outcomes of live policy reconciliations"}, []string{"disposition"}),
		cleanupPending:      prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_policy_cleanup_pending", Help: "Whether slot or link cleanup remains outstanding"}),
		reconcileDuration:   prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ztap_policy_reconcile_duration_seconds", Help: "Time spent compiling and applying a native policy snapshot", Buckets: prometheus.DefBuckets}),
		compiledRules:       prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_compiled_rules", Help: "Number of compiled policy rules in the last applied snapshot"}),
		enforcedCgroups:     prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_enforced_cgroups", Help: "Number of subject cgroups in the last applied snapshot"}),
		quarantinedCgroups:  prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_quarantined_cgroups", Help: "Number of subject cgroups with a quarantined direction"}),
		unresolvedRunning:   prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_unresolved_running_containers", Help: "Running local containers with an identity that could not be resolved to a cgroup"}),
		classificationDelay: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ztap_pod_start_classification_delay_seconds", Help: "Time from observing a running container to installing its cgroup classification", Buckets: prometheus.DefBuckets}),
		activePolicyEpoch:   prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_active_policy_epoch", Help: "Active instance-owned policy epoch"}),
		programGeneration:   prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "ztap_active_enforcement_generation", Help: "Active compatible pinned program generation"}, []string{"generation"}),
		lastReconciliation:  prometheus.NewGauge(prometheus.GaugeOpts{Name: "ztap_last_successful_reconciliation_timestamp_seconds", Help: "Unix time of the last successful policy reconciliation by this controller"}),
		packetDecisions:     prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ztap_packet_decisions_total", Help: "Packet decisions reported by the persistent engine counters"}, []string{"action", "direction", "reason"}),
		flowDrops:           prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ztap_flow_events_dropped_total", Help: "Flow events suppressed or rejected by the engine"}, []string{"reason"}),
		slotCleanupFailures: prometheus.NewCounter(prometheus.CounterOpts{Name: "ztap_policy_slot_cleanup_failures_total", Help: "Policy slot cleanup failures observed by the engine"}),
		lastDecisions:       make(map[string]uint64),
		lastDrops:           make(map[string]uint64),
	}
	registry.MustRegister(agent.readyMetric)
	registry.MustRegister(agent.enforcingMetric)
	registry.MustRegister(agent.networkPolicies)
	registry.MustRegister(agent.reconciliations)
	registry.MustRegister(agent.dispositions)
	registry.MustRegister(agent.cleanupPending)
	for _, d := range []enforcer.Disposition{enforcer.NotCommitted, enforcer.Unchanged, enforcer.Committed} {
		agent.dispositions.WithLabelValues(d.String()).Add(0)
	}
	registry.MustRegister(agent.reconcileDuration)
	registry.MustRegister(agent.compiledRules)
	registry.MustRegister(agent.enforcedCgroups)
	registry.MustRegister(agent.quarantinedCgroups)
	registry.MustRegister(agent.unresolvedRunning)
	registry.MustRegister(agent.classificationDelay)
	registry.MustRegister(agent.activePolicyEpoch)
	registry.MustRegister(agent.programGeneration)
	registry.MustRegister(agent.lastReconciliation)
	registry.MustRegister(agent.packetDecisions)
	registry.MustRegister(agent.flowDrops)
	registry.MustRegister(agent.slotCleanupFailures)
	for _, state := range []string{"observed", "accepted", "rejected"} {
		agent.networkPolicies.WithLabelValues(state).Set(0)
	}
	for _, result := range []string{"success", "rejected", "error"} {
		agent.reconciliations.WithLabelValues(result).Add(0)
	}
	agent.unresolvedRunning.Set(0)
	for _, metric := range enforcer.EngineDecisionMetricLabels() {
		agent.packetDecisions.WithLabelValues(metric.Action, metric.Direction, metric.Reason).Add(0)
	}
	for _, metric := range enforcer.EngineEventDropMetricLabels() {
		agent.flowDrops.WithLabelValues(metric.Reason).Add(0)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", getOnly(agent.handleHealth))
	mux.HandleFunc("/readyz", getOnly(agent.handleReady))
	mux.Handle("/metrics", getOnlyHandler(promhttp.HandlerFor(registry, promhttp.HandlerOpts{})))
	agent.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := agent.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			agent.errors <- err
		}
		close(agent.errors)
	}()
	return agent, nil
}

// recordReconciliation separates controller success from kernel publication.
// An active candidate updates policy gauges even if the lifecycle write failed.
// A rejected transaction leaves the previous enforcement gauges intact.
// It returns false if shutdown began before status publication.
func (a *nativeAgentHTTP) recordReconciliation(ctx context.Context, observed int, result enforcer.ReconcileResult, reconcileErr error, duration time.Duration, dryRun bool) bool {
	// An older polling sample must not overwrite the returned epoch.
	a.engineMetricsMu.Lock()
	defer a.engineMetricsMu.Unlock()
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	// Cancellation can arrive while waiting for an in-flight metrics poll.
	if ctx.Err() != nil {
		return false
	}
	if a.reconcileDuration != nil {
		a.reconcileDuration.Observe(max(duration, 0).Seconds())
	}
	if !dryRun && a.dispositions != nil {
		a.dispositions.WithLabelValues(result.Apply.Disposition.String()).Inc()
	}
	if result.Apply.StateKnown {
		a.enforcing = result.Apply.Epoch != 0
		if a.activePolicyEpoch != nil {
			a.activePolicyEpoch.Set(float64(result.Apply.Epoch))
		}
		if a.cleanupPending != nil {
			a.cleanupPending.Set(boolGauge(result.Apply.CleanupPending))
		}
	}
	resultLabel := "success"
	if reconcileErr != nil {
		resultLabel = "error"
	} else {
		if a.lastReconciliation != nil {
			a.lastReconciliation.Set(float64(time.Now().Unix()))
		}
		if len(result.Rejected) != 0 {
			resultLabel = "rejected"
		}
	}
	if a.reconciliations != nil {
		a.reconciliations.WithLabelValues(resultLabel).Inc()
	}
	quarantined := 0
	for _, subject := range result.PolicySet.Subjects {
		if subject.Quarantined != 0 {
			quarantined++
		}
	}
	switch {
	case reconcileErr != nil && result.Apply.Active():
		a.reason = "status_error"
	case reconcileErr != nil:
		a.reason = "apply_error"
	case dryRun:
		a.enforcing = false
		a.reason = "dry_run"
	case quarantined > 0:
		a.reason = "quarantined"
	default:
		a.reason = "ok"
	}
	a.ready = a.reason == "ok"
	if a.enforcingMetric != nil {
		a.enforcingMetric.Set(boolGauge(a.enforcing))
	}
	if a.readyMetric != nil {
		a.readyMetric.Set(boolGauge(a.ready))
	}
	if !result.Apply.Active() && (!dryRun || reconcileErr != nil) {
		return true
	}
	if a.networkPolicies != nil && observed >= 0 {
		accepted := observed - len(result.Rejected)
		if accepted < 0 {
			accepted = 0
		}
		a.networkPolicies.WithLabelValues("observed").Set(float64(observed))
		a.networkPolicies.WithLabelValues("accepted").Set(float64(accepted))
		a.networkPolicies.WithLabelValues("rejected").Set(float64(len(result.Rejected)))
	}
	if a.compiledRules != nil {
		a.compiledRules.Set(float64(len(result.PolicySet.Rules)))
	}
	if a.enforcedCgroups != nil {
		enforced := len(result.PolicySet.Subjects)
		if dryRun {
			enforced = 0
		}
		a.enforcedCgroups.Set(float64(enforced))
	}
	if a.quarantinedCgroups != nil {
		a.quarantinedCgroups.Set(float64(quarantined))
	}
	return true
}

func (a *nativeAgentHTTP) recordResolutionTelemetry(unresolved int) {
	if a == nil {
		return
	}
	if unresolved < 0 {
		unresolved = 0
	}
	a.stateMu.Lock()
	if a.unresolvedRunning != nil {
		a.unresolvedRunning.Set(float64(unresolved))
	}
	a.stateMu.Unlock()
}

// Recovered classifications predate this process's first observations.
func (a *nativeAgentHTTP) seedClassifications(recovered []uint64) {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	a.classifiedCgroups = make(map[uint64]time.Time, len(recovered))
	for _, id := range recovered {
		a.classifiedCgroups[id] = time.Time{}
	}
}

// recordClassification observes the watcher gap for newly classified
// cgroups, including those without a selecting policy. A cgroup stays
// classified across policy updates until it leaves the committed set.
func (a *nativeAgentHTTP) recordClassification(observedAt map[uint64]time.Time, set policy.PolicySet, installedAt time.Time, dryRun bool) nativeClassificationReport {
	if a == nil || dryRun {
		return nativeClassificationReport{}
	}
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	current := make(map[uint64]time.Time, len(set.ClassifiedCgroups))
	report := nativeClassificationReport{}
	for _, id := range set.ClassifiedCgroups {
		if _, duplicate := current[id]; id == 0 || duplicate {
			continue
		}
		committedAt, exists := a.classifiedCgroups[id]
		if !exists {
			committedAt = installedAt
		}
		current[id] = committedAt
		firstObserved := observedAt[id]
		if committedAt.IsZero() || firstObserved.IsZero() {
			continue
		}
		current[id] = time.Time{}
		delay := committedAt.Sub(firstObserved)
		if delay < 0 {
			delay = 0
		}
		if a.classificationDelay != nil {
			a.classificationDelay.Observe(delay.Seconds())
		}
		report.count++
		if delay > report.maxDelay {
			report.maxDelay = delay
		}
	}
	a.classifiedCgroups = current
	return report
}

func (a *nativeAgentHTTP) setEngineMetricsProvider(provider enforcer.MetricsProvider) {
	if a == nil {
		return
	}
	a.engineMetricsMu.Lock()
	defer a.engineMetricsMu.Unlock()
	a.engineMetrics = provider
	// A newly assigned provider starts a new cumulative counter source.
	a.stateMu.Lock()
	a.lastDecisions = make(map[string]uint64)
	a.lastDrops = make(map[string]uint64)
	a.lastCleanupFailures = 0
	a.stateMu.Unlock()
}

func (a *nativeAgentHTTP) refreshEngineMetrics() {
	if a == nil {
		return
	}
	// Collection and publication are one ordered operation. Otherwise a slow
	// older snapshot can be mistaken for a map reset and counted a second time.
	a.engineMetricsMu.Lock()
	defer a.engineMetricsMu.Unlock()
	provider := a.engineMetrics
	if provider == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	snapshot, err := provider.MetricsSnapshot(ctx)
	cancel()
	if err != nil {
		return
	}
	a.stateMu.Lock()
	if a.lastDecisions == nil {
		a.lastDecisions = make(map[string]uint64)
	}
	if a.lastDrops == nil {
		a.lastDrops = make(map[string]uint64)
	}
	if a.activePolicyEpoch != nil {
		a.activePolicyEpoch.Set(float64(snapshot.ActivePolicyEpoch))
	}
	if a.cleanupPending != nil {
		a.cleanupPending.Set(boolGauge(snapshot.CleanupPending))
	}
	if snapshot.ActivePolicyEpoch != 0 {
		a.enforcing = true
		if a.enforcingMetric != nil {
			a.enforcingMetric.Set(1)
		}
	}
	if a.programGeneration != nil && snapshot.ProgramGeneration != "" {
		if a.lastGeneration != "" && a.lastGeneration != snapshot.ProgramGeneration {
			a.programGeneration.DeleteLabelValues(a.lastGeneration)
		}
		a.programGeneration.WithLabelValues(snapshot.ProgramGeneration).Set(1)
		a.lastGeneration = snapshot.ProgramGeneration
	}
	for _, decision := range snapshot.Decisions {
		key := decision.Action + "\x00" + decision.Direction + "\x00" + decision.Reason
		previous := a.lastDecisions[key]
		delta := counterDelta(previous, decision.Count)
		if delta != 0 && a.packetDecisions != nil {
			a.packetDecisions.WithLabelValues(decision.Action, decision.Direction, decision.Reason).Add(float64(delta))
		}
		a.lastDecisions[key] = decision.Count
	}
	for _, drop := range snapshot.EventDrops {
		previous := a.lastDrops[drop.Reason]
		delta := counterDelta(previous, drop.Count)
		if delta != 0 && a.flowDrops != nil {
			a.flowDrops.WithLabelValues(drop.Reason).Add(float64(delta))
		}
		a.lastDrops[drop.Reason] = drop.Count
	}
	delta := counterDelta(a.lastCleanupFailures, snapshot.SlotCleanupFailures)
	if delta != 0 && a.slotCleanupFailures != nil {
		a.slotCleanupFailures.Add(float64(delta))
	}
	a.lastCleanupFailures = snapshot.SlotCleanupFailures
	a.stateMu.Unlock()
}

func counterDelta(previous, current uint64) uint64 {
	if current >= previous {
		return current - previous
	}
	// A kernel map can be recreated after a process restart. Treat the new
	// value as the delta rather than allowing a wrapped subtraction to create
	// an enormous Prometheus increment.
	return current
}

func (a *nativeAgentHTTP) startEngineMetricsPolling(ctx context.Context) func() {
	if a == nil || ctx == nil {
		return nil
	}
	pollCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.refreshEngineMetrics()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-ticker.C:
				a.refreshEngineMetrics()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

func (a *nativeAgentHTTP) markStopping() {
	a.stateMu.Lock()
	a.ready = false
	a.reason = "stopping"
	if a.readyMetric != nil {
		a.readyMetric.Set(0)
	}
	a.stateMu.Unlock()
}

func boolGauge(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func (a *nativeAgentHTTP) handleHealth(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, http.StatusOK, nativeAgentHealthResponse{Status: "ok", Version: agentVersion()})
}

func (a *nativeAgentHTTP) handleReady(w http.ResponseWriter, _ *http.Request) {
	a.stateMu.RLock()
	response := nativeAgentHealthResponse{
		Status:    "not_ready",
		Ready:     a.ready,
		Enforcing: a.enforcing,
		Reason:    a.reason,
	}
	status := http.StatusServiceUnavailable
	if a.ready {
		response.Status = "ready"
		status = http.StatusOK
	}
	a.stateMu.RUnlock()
	a.writeJSON(w, status, response)
}

func (a *nativeAgentHTTP) writeJSON(w http.ResponseWriter, status int, response nativeAgentHealthResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

func getOnly(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		handler(w, r)
	}
}

func getOnlyHandler(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func (a *nativeAgentHTTP) errorsCh() <-chan error { return a.errors }

func (a *nativeAgentHTTP) close(ctx context.Context) error {
	if a == nil || a.server == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("native agent HTTP shutdown context is nil")
	}
	a.markStopping()
	return a.server.Shutdown(ctx)
}

func agentVersion() string {
	if strings.TrimSpace(BuildVersion) == "" {
		return "dev"
	}
	return BuildVersion
}
