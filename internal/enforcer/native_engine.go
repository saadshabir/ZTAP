package enforcer

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/saadshabir/ZTAP/internal/policy"
)

// ReconcileResult keeps proposed policy and diagnostics separate from the
// kernel outcome. Failures before engine application leave Apply at its zero
// value. Validation under the engine lock also reports the installed state.
type ReconcileResult struct {
	policy.CompileResult
	Apply ApplyResult
}

// ReconcileNativePolicySnapshot compiles one caller-provided Kubernetes
// snapshot and applies its complete policy set through the instance-owned
// engine. The caller owns snapshot freshness and engine lifecycle.
func ReconcileNativePolicySnapshot(ctx context.Context, engine Engine, policies []policy.NativeNetworkPolicy, input ResolutionSnapshot) (ReconcileResult, error) {
	if ctx == nil {
		return ReconcileResult{}, errors.New("policy reconciliation context is nil")
	}
	if engine == nil {
		return ReconcileResult{}, errors.New("policy reconciliation engine is nil")
	}
	if err := ctx.Err(); err != nil {
		return ReconcileResult{}, err
	}

	compiled, err := policy.CompileNativePolicies(policies, input.ResolutionInput)
	if err != nil {
		return ReconcileResult{}, fmt.Errorf("compile native policy snapshot: %w", err)
	}
	result := ReconcileResult{CompileResult: compiled}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	for _, pod := range input.Pods {
		if pod.Local && !pod.HostNetwork {
			result.PolicySet.ClassifiedCgroups = append(result.PolicySet.ClassifiedCgroups, pod.CgroupIDs...)
		}
	}
	slices.Sort(result.PolicySet.ClassifiedCgroups)
	result.PolicySet.ClassifiedCgroups = slices.Compact(result.PolicySet.ClassifiedCgroups)
	// Classification includes unselected workloads, so the compiler's earlier
	// capacity check alone cannot establish that the final slot fits.
	candidate := Candidate{Policy: result.PolicySet, Owners: input.Owners}
	if err := policy.ValidatePolicySet(candidate.Policy); err != nil {
		return result, fmt.Errorf("validate native policy snapshot: %w", err)
	}
	if err := candidate.validateOwners(true); err != nil {
		return result, fmt.Errorf("validate native workload ownership: %w", err)
	}
	result.Apply, err = engine.Apply(ctx, candidate)
	if err != nil {
		return result, fmt.Errorf("apply native policy snapshot: %w", err)
	}
	return result, nil
}
