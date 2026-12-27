//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/policy"
	"k8s.io/client-go/tools/cache"
)

// runNativeAgentReconciliation owns the single-consumer event loop after the
// informer caches and engine have been initialized. Keeping this boundary
// independent from client-go makes startup, rejection recovery, retries, and
// shutdown testable without a Kubernetes API server or privileged eBPF maps.
func runNativeAgentReconciliation(ctx context.Context, dirty <-chan struct{}, statusErrors <-chan error, status *nativeAgentHTTP, options Options, reconcile nativeAgentReconcileFunc) error {
	if ctx == nil {
		return errors.New("native agent reconciliation context is nil")
	}
	if dirty == nil {
		return errors.New("native agent dirty queue is nil")
	}
	if status == nil {
		return errors.New("native agent status is nil")
	}
	if reconcile == nil {
		return errors.New("native agent reconcile function is nil")
	}

	var reconcileSequence uint64
	diagnosticState := newNativeDiagnosticLogState()
	nextReconcileID := func() string {
		return fmt.Sprintf("reconcile-%d", atomic.AddUint64(&reconcileSequence, 1))
	}

	var retryTimer *time.Timer
	var retryC <-chan time.Time
	var applyRetryDelay, resolutionRetryDelay time.Duration
	scheduleRetry := func(delay time.Duration) {
		if retryTimer == nil {
			retryTimer = time.NewTimer(delay)
			retryC = retryTimer.C
			return
		}
		if !retryTimer.Stop() {
			select {
			case <-retryTimer.C:
			default:
			}
		}
		retryTimer.Reset(delay)
	}
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
		}
		retryC = nil
	}
	defer stopRetry()

	reconcileOnce := func(initial bool) error {
		if ctx.Err() != nil {
			return nil
		}
		operationID := nextReconcileID()
		reconcileStart := time.Now()
		result, observedPolicies, telemetry, err := reconcile()
		reconcileDuration := time.Since(reconcileStart)
		if ctx.Err() != nil {
			return nil
		}
		if telemetry.valid {
			status.recordResolutionTelemetry(telemetry.unresolvedRunningContainers)
		}
		if !status.recordReconciliation(ctx, observedPolicies, result, err, reconcileDuration, options.DryRun) {
			return nil
		}
		var classification nativeClassificationReport
		if result.Apply.Active() {
			classification = status.recordClassification(telemetry.classificationObservedAt, result.PolicySet, time.Now(), options.DryRun)
			status.refreshEngineMetrics()
		}
		logNativeReconcile(options, operationID, observedPolicies, reconcileDuration, result, telemetry.unresolvedRunningContainers, classification, err, diagnosticState)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if initial && !errors.Is(err, enforcer.ErrIdentityUncertain) {
				return fmt.Errorf("initial native policy reconciliation: %w", err)
			}
			applyRetryDelay = nextNativeAgentRetryDelay(applyRetryDelay)
			scheduleRetry(applyRetryDelay)
			return nil
		}

		if ctx.Err() != nil {
			return nil
		}
		applyRetryDelay = 0
		if telemetry.unresolvedRunningContainers > 0 {
			resolutionRetryDelay = nextNativeAgentRetryDelay(resolutionRetryDelay)
			scheduleRetry(resolutionRetryDelay)
		} else {
			resolutionRetryDelay = 0
			stopRetry()
		}
		return nil
	}

	// Cache add events are only signals that the initial full snapshot may be
	// ready. Consume them after engine initialization and immediately before
	// the first full snapshot so startup does not repeat the same snapshot after
	// the fixed debounce window.
	drainNativeAgentDirty(dirty)
	if err := reconcileOnce(true); err != nil {
		return err
	}
	for {
		// A caller cancellation is a clean lifecycle transition. Check it
		// before selecting alongside the status-server channel so a listener
		// error that becomes ready at the same time cannot turn shutdown into
		// a reported agent failure.
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case err, ok := <-statusErrors:
			if !ok {
				statusErrors = nil
				continue
			}
			return nativeAgentStatusError(ctx, err)
		case <-dirty:
			if !waitNativeAgentDebounce(ctx, dirty) {
				return nil
			}
			if err := reconcileOnce(false); err != nil {
				return err
			}
		case <-retryC:
			retryTimer = nil
			retryC = nil
			if err := reconcileOnce(false); err != nil {
				return err
			}
		}
	}
}

func nativeAgentStatusError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("native agent status server: %w", err)
}

func nextNativeAgentRetryDelay(previous time.Duration) time.Duration {
	if previous <= 0 {
		return nativeAgentRetryInterval
	}
	if previous >= nativeAgentRetryMax/2 {
		return nativeAgentRetryMax
	}
	return previous * 2
}

func waitNativeAgentDebounce(ctx context.Context, dirty <-chan struct{}) bool {
	timer := time.NewTimer(nativeAgentDebounce)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-dirty:
			// Drain events in one fixed window. Resetting the timer for every
			// event could postpone reconciliation indefinitely under churn.
		case <-timer.C:
			return true
		}
	}
}

// replaceNativeAgentHandler keeps event handlers tiny and non-blocking. The
// bounded channel is attached directly to each informer.
func replaceNativeAgentHandler(informer cache.SharedIndexInformer, dirty chan<- struct{}) (cache.ResourceEventHandlerRegistration, error) {
	return informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(any) { signalNativeAgentDirty(dirty) },
		UpdateFunc: func(old, current any) {
			if nativeObjectChanged(old, current) {
				signalNativeAgentDirty(dirty)
			}
		},
		DeleteFunc: func(any) { signalNativeAgentDirty(dirty) },
	})
}

func signalNativeAgentDirty(dirty chan<- struct{}) {
	if dirty == nil {
		return
	}
	select {
	case dirty <- struct{}{}:
	default:
	}
}

func drainNativeAgentDirty(dirty <-chan struct{}) {
	if dirty == nil {
		return
	}
	for {
		select {
		case <-dirty:
		default:
			return
		}
	}
}

type nativeClassificationReport struct {
	count    int
	maxDelay time.Duration
}

type nativeDiagnosticIdentity struct {
	UID        string
	Document   int
	Namespace  string
	Name       string
	Generation int64
	// Field and Message are only part of the identity for offline or synthetic
	// diagnostics that have no Kubernetes generation. Live resources are
	// deduplicated strictly by resource identity and generation.
	Field   string
	Message string
}

type nativeDiagnosticLogState struct {
	seen map[nativeDiagnosticIdentity]struct{}
}

func newNativeDiagnosticLogState() *nativeDiagnosticLogState {
	return &nativeDiagnosticLogState{seen: make(map[nativeDiagnosticIdentity]struct{})}
}

// logNew emits each rejected-policy diagnostic once while its resource
// generation remains present in the current snapshot. A retry with the same
// generation is therefore quiet, while a corrected or recreated resource can
// produce a fresh diagnostic. Failed snapshots retain the previous set until
// a successful snapshot proves which resources are still present.
func (s *nativeDiagnosticLogState) logNew(options Options, operationID string, rejected []policy.RejectedPolicy, prune bool) {
	if s == nil {
		return
	}
	current := make(map[nativeDiagnosticIdentity]struct{}, len(rejected))
	for _, diagnostic := range rejected {
		key := nativeDiagnosticIdentity{
			UID:        diagnostic.UID,
			Document:   diagnostic.Document,
			Namespace:  diagnostic.Namespace,
			Name:       diagnostic.Name,
			Generation: diagnostic.Generation,
		}
		if diagnostic.Generation <= 0 {
			key.Field = diagnostic.Field
			key.Message = diagnostic.Message
		}
		current[key] = struct{}{}
		if _, exists := s.seen[key]; exists {
			continue
		}
		slog.Default().Warn("native policy rejected",
			"operation_id", operationID,
			"node", options.NodeName,
			"document", diagnostic.Document,
			"namespace", diagnostic.Namespace,
			"name", diagnostic.Name,
			"uid", diagnostic.UID,
			"generation", diagnostic.Generation,
			"field", diagnostic.Field,
			"message", diagnostic.Message,
		)
	}
	if prune {
		s.seen = current
	} else {
		if s.seen == nil {
			s.seen = make(map[nativeDiagnosticIdentity]struct{}, len(current))
		}
		for key := range current {
			s.seen[key] = struct{}{}
		}
	}
}

func logNativeReconcile(options Options, operationID string, observed int, duration time.Duration, result enforcer.ReconcileResult, unresolved int, classification nativeClassificationReport, err error, diagnosticState *nativeDiagnosticLogState) {
	diagnosticState.logNew(options, operationID, result.Rejected, err == nil || result.Apply.Active())
	accepted := observed - len(result.Rejected)
	if accepted < 0 {
		accepted = 0
	}
	quarantined := 0
	for _, subject := range result.PolicySet.Subjects {
		if subject.Quarantined != 0 {
			quarantined++
		}
	}
	attrs := []any{
		"operation_id", operationID,
		"node", options.NodeName,
		"observed_policies", observed,
		"accepted_policies", accepted,
		"rejected_policies", len(result.Rejected),
		"subjects", len(result.PolicySet.Subjects),
		"quarantined_cgroups", quarantined,
		"rules", len(result.PolicySet.Rules),
		"duration_seconds", duration.Seconds(),
		"dry_run", options.DryRun,
		"disposition", result.Apply.Disposition.String(),
		"new_classifications", classification.count,
		"max_classification_delay_seconds", classification.maxDelay.Seconds(),
		"unresolved_running_containers", unresolved,
	}
	var resolution policy.ResolutionError
	if errors.As(err, &resolution) {
		attrs = append(attrs, "transient_resolution", resolution.Transient)
	}
	if result.Apply.StateKnown {
		attrs = append(attrs, "policy_epoch", result.Apply.Epoch, "cleanup_pending", result.Apply.CleanupPending)
	}
	switch {
	case err != nil:
		message := "native policy reconciliation failed before publication"
		if result.Apply.Active() {
			message = "native policy is active but lifecycle status publication failed"
		}
		slog.Default().Warn(message, append(attrs, "error", err)...)
	case options.DryRun:
		slog.Default().Info("native policy snapshot validated in dry run", attrs...)
	case len(result.Rejected) != 0:
		slog.Default().Warn("native policy snapshot applied with quarantined policies", attrs...)
	default:
		slog.Default().Info("native policy snapshot applied", attrs...)
	}
}

type nativeDryRunEngine struct{}

func (nativeDryRunEngine) Apply(ctx context.Context, _ enforcer.Candidate) (enforcer.ApplyResult, error) {
	if ctx == nil {
		return enforcer.ApplyResult{}, errors.New("dry-run engine context is nil")
	}
	return enforcer.ApplyResult{}, ctx.Err()
}

func (nativeDryRunEngine) Close() error { return nil }
