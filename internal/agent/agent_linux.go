//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/node"
	corelisters "k8s.io/client-go/listers/core/v1"
	networkinglisters "k8s.io/client-go/listers/networking/v1"
	"k8s.io/client-go/tools/cache"
)

const (
	nativeAgentRetryInterval = time.Second
	nativeAgentRetryMax      = time.Minute
	nativeAgentCacheSyncMax  = time.Minute
	nativeAgentDebounce      = 50 * time.Millisecond
)

type nativeSnapshotTelemetry struct {
	classificationObservedAt    map[uint64]time.Time
	unresolvedRunningContainers int
	valid                       bool
}

type nativeAgentReconcileFunc func() (enforcer.ReconcileResult, int, nativeSnapshotTelemetry, error)

// Run owns one informer-cache snapshot and one
// instance-owned engine for the life of the process. Every relevant event causes a
// complete candidate to be compiled before it is handed to Engine.Apply.
func Run(ctx context.Context, client Client, options Options) (returnErr error) {
	if ctx == nil {
		return errors.New("native agent context is nil")
	}
	if client == nil {
		return errors.New("native agent kubernetes client is nil")
	}
	statusListener := options.StatusListener
	if statusListener != nil {
		// The option transfers ownership to the agent, including when startup
		// fails before the HTTP server is created.
		defer func() { _ = statusListener.Close() }()
	}
	if strings.TrimSpace(options.NodeName) == "" {
		return errors.New("native agent node name is required")
	}
	// Cancellation before startup is a clean lifecycle transition. Check it
	// before creating the host lock or starting any externally visible state.
	if err := ctx.Err(); err != nil {
		return nil
	}
	if strings.TrimSpace(options.CgroupRoot) == "" {
		options.CgroupRoot = "/sys/fs/cgroup"
	}
	if strings.TrimSpace(options.BPFFSRoot) == "" {
		options.BPFFSRoot = "/sys/fs/bpf"
	}
	if strings.TrimSpace(options.RunDir) == "" {
		options.RunDir = "/run/ztap"
	}
	unlock, err := node.AcquireAgentLock(options.RunDir)
	if err != nil {
		return err
	}
	defer func() {
		if unlockErr := unlock(); unlockErr != nil && returnErr == nil {
			returnErr = unlockErr
		}
	}()
	// Cancellation may arrive while waiting for the node lock. Do not start
	// HTTP or informer state after ownership is acquired if shutdown already
	// won the race.
	if err := ctx.Err(); err != nil {
		return nil
	}
	if strings.TrimSpace(options.Version) == "" {
		options.Version = "dev"
	}
	status, err := startNativeAgentHTTPWithListener(options.Listen, statusListener, options.Version)
	if err != nil {
		return err
	}
	slog.Default().Warn("native agent cannot detect every other NetworkPolicy enforcer; coexistence is unsupported", "node", options.NodeName)
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutdownErr := status.close(shutdownCtx); shutdownErr != nil && returnErr == nil {
			returnErr = fmt.Errorf("close native agent status server: %w", shutdownErr)
		}
	}()

	// Recover the committed kernel state while API access and identity facts
	// are still unavailable. Cache sync failure must only release local handles.
	resolver := node.NewResolver(options.CgroupRoot)
	var engine enforcer.Engine
	var linuxEngine *enforcer.LinuxEngine
	if options.DryRun {
		engine = nativeDryRunEngine{}
	} else {
		var guard *enforcer.WorkloadGuardOptions
		if options.WorkloadGuard {
			guard, err = node.LoadGuardBootstrap(options.RunDir, options.CgroupRoot, options.NodeName, options.PodUID)
			if err != nil {
				return fmt.Errorf("verify workload guard bootstrap: %w", err)
			}
		}
		linuxEngine, err = enforcer.NewLinuxEngine(ctx, enforcer.LinuxEngineOptions{
			CgroupRoot: options.CgroupRoot,
			BPFFSRoot:  options.BPFFSRoot,
			Guard:      guard,
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("create linux enforcement engine: %w", err)
		}
		engine = linuxEngine
		status.seedClassifications(linuxEngine.ClassifiedCgroups())
	}
	var stopFlows func()
	defer func() {
		status.markStopping()
		if stopFlows != nil {
			stopFlows()
		}
		if closeErr := engine.Close(); closeErr != nil && returnErr == nil {
			returnErr = fmt.Errorf("close native enforcement engine: %w", closeErr)
		}
	}()
	if provider, ok := engine.(enforcer.MetricsProvider); ok {
		status.setEngineMetricsProvider(provider)
		defer status.setEngineMetricsProvider(nil)
		stopMetrics := status.startEngineMetricsPolling(ctx)
		defer stopMetrics()
	}
	var decisionHistory *flowDecisionHistory
	var flowReady chan struct{}
	if options.OTLPFlowLogs && linuxEngine != nil {
		decisionHistory = &flowDecisionHistory{}
		flowReady = make(chan struct{})
		stopFlows = startNativeFlowTelemetry(ctx, flowReady, options, status.registry, decisionHistory)
	}

	informers := newNativeAgentInformers(client, strings.TrimSpace(options.NodeName))
	informerCtx, stopInformers := context.WithCancel(ctx)
	var informerWorkers sync.WaitGroup
	defer func() {
		stopInformers()
		informerWorkers.Wait()
	}()
	workers := informers.all()
	listers := snapshotListers{
		policies:   networkinglisters.NewNetworkPolicyLister(informers.policies.GetIndexer()),
		pods:       corelisters.NewPodLister(informers.pods.GetIndexer()),
		namespaces: corelisters.NewNamespaceLister(informers.namespaces.GetIndexer()),
		nodes:      corelisters.NewNodeLister(informers.nodes.GetIndexer()),
	}
	dirty := make(chan struct{}, 1)
	// The informer callbacks never block cache workers, even during a slow
	// apply; bursts collapse into one pending reconciliation.
	checkers := make([]cache.DoneChecker, 0, len(workers))
	for name, informer := range workers {
		registration, err := replaceNativeAgentHandler(informer, dirty)
		if err != nil {
			return fmt.Errorf("register %s dirty signal: %w", name, err)
		}
		// Initial Add callbacks must finish before the first snapshot drains
		// their signals. Each registration also waits for its store to sync.
		checkers = append(checkers, registration.HasSyncedChecker())
	}

	for _, informer := range workers {
		informerWorkers.Go(func() { informer.Run(informerCtx.Done()) })
	}
	if err := waitForNativeAgentCacheSync(ctx, nativeAgentCacheSyncMax, checkers...); err != nil {
		if err := ctx.Err(); err != nil {
			return nil
		}
		return err
	}

	reconcile := func() (enforcer.ReconcileResult, int, nativeSnapshotTelemetry, error) {
		policies, input, telemetry, err := nativePolicySnapshot(options.NodeName, listers, resolver)
		if err != nil {
			return enforcer.ReconcileResult{}, 0, telemetry, err
		}
		applyEngine := engine
		if decisionHistory != nil {
			applyEngine = flowAttributingEngine{
				LinuxEngine: linuxEngine,
				history:     decisionHistory,
				subjects:    flowSubjects(input.Pods),
			}
		}
		result, err := enforcer.ReconcileNativePolicySnapshot(ctx, applyEngine, policies, input)
		if err == nil && flowReady != nil {
			close(flowReady)
			flowReady = nil
		}
		return result, len(policies), telemetry, err
	}
	return runNativeAgentReconciliation(ctx, dirty, status.errorsCh(), status, options, reconcile)
}

func waitForNativeAgentCacheSync(ctx context.Context, timeout time.Duration, synced ...cache.DoneChecker) error {
	if ctx == nil {
		return errors.New("native agent cache sync context is nil")
	}
	if timeout <= 0 {
		return errors.New("native agent cache sync timeout must be positive")
	}
	if len(synced) == 0 {
		return errors.New("native agent cache sync requires at least one informer")
	}
	for index, checker := range synced {
		if checker == nil {
			return fmt.Errorf("native agent cache sync informer %d is nil", index)
		}
	}
	syncCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if cache.WaitFor(syncCtx, "", synced...) {
		// Shutdown takes precedence if it coincides with the final sync notification.
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := syncCtx.Err(); err != nil {
		return fmt.Errorf("kubernetes informer caches failed to sync within %s: %w", timeout, err)
	}
	return errors.New("kubernetes informer caches failed to sync")
}
