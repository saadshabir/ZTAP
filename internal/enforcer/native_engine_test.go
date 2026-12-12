package enforcer

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/saadshabir/ZTAP/internal/policy"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type recordingNativeEngine struct {
	applyCalls int
	applied    policy.PolicySet
	owners     map[uint64]WorkloadIdentity
	result     ApplyResult
	err        error
}

func (e *recordingNativeEngine) Apply(_ context.Context, candidate Candidate) (ApplyResult, error) {
	e.applyCalls++
	e.applied, e.owners = candidate.Policy, candidate.Owners
	return e.result, e.err
}

func (*recordingNativeEngine) Close() error { return nil }

func TestReconcileNativePolicySnapshotCompilesAndAppliesCompleteSet(t *testing.T) {
	engine := &recordingNativeEngine{}
	policies := []policy.NativeNetworkPolicy{nativeDefaultDenyPolicy()}
	input := ResolutionSnapshot{
		Owners: map[uint64]WorkloadIdentity{42: testOwner(42)},
		ResolutionInput: policy.ResolutionInput{
			NodeIPs:    []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Namespaces: []policy.ResolvedNamespace{{Name: "default"}},
			Pods: []policy.ResolvedPod{{
				Namespace: "default",
				Name:      "api",
				Labels:    map[string]string{"app": "api"},
				PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.2")},
				CgroupIDs: []uint64{42},
				Local:     true,
			}},
		},
	}

	result, err := ReconcileNativePolicySnapshot(context.Background(), engine, policies, input)
	if err != nil {
		t.Fatalf("ReconcileNativePolicySnapshot failed: %v", err)
	}
	if engine.applyCalls != 1 {
		t.Fatalf("engine Apply calls = %d, want 1", engine.applyCalls)
	}
	if !reflect.DeepEqual(engine.applied, result.PolicySet) {
		t.Fatalf("applied set = %#v, compile result = %#v", engine.applied, result.PolicySet)
	}
	if len(result.PolicySet.Subjects) != 1 || result.PolicySet.Subjects[0].CgroupID != 42 || result.PolicySet.Subjects[0].Isolated != policy.DirectionIngress {
		t.Fatalf("compiled default-deny subject = %#v", result.PolicySet.Subjects)
	}
	if len(result.PolicySet.Rules) != 0 {
		t.Fatalf("default-deny policy emitted allow rules: %#v", result.PolicySet.Rules)
	}
}

func TestReconcileNativePolicySnapshotDoesNotApplyIncompleteResolution(t *testing.T) {
	engine := &recordingNativeEngine{}
	input := ResolutionSnapshot{
		Owners: map[uint64]WorkloadIdentity{42: testOwner(42)},
		ResolutionInput: policy.ResolutionInput{
			NodeIPs: []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Pods: []policy.ResolvedPod{{
				Namespace: "default",
				Name:      "api",
				Labels:    map[string]string{"app": "api"},
				CgroupIDs: []uint64{42},
				Local:     true,
			}},
		},
	}

	_, err := ReconcileNativePolicySnapshot(context.Background(), engine, []policy.NativeNetworkPolicy{nativeDefaultDenyPolicy()}, input)
	if err == nil {
		t.Fatal("ReconcileNativePolicySnapshot accepted missing namespace facts")
	}
	if engine.applyCalls != 0 {
		t.Fatalf("engine Apply calls = %d, want 0 after compilation failure", engine.applyCalls)
	}
}

func TestReconcileNativePolicySnapshotReturnsCandidateWhenApplyFails(t *testing.T) {
	applyErr := errors.New("injected engine failure")
	engine := &recordingNativeEngine{err: applyErr}
	input := ResolutionSnapshot{
		Owners: map[uint64]WorkloadIdentity{42: testOwner(42)},
		ResolutionInput: policy.ResolutionInput{
			NodeIPs:    []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Namespaces: []policy.ResolvedNamespace{{Name: "default"}},
			Pods: []policy.ResolvedPod{{
				Namespace: "default",
				Name:      "api",
				Labels:    map[string]string{"app": "api"},
				CgroupIDs: []uint64{42},
				Local:     true,
			}},
		},
	}

	for _, outcome := range []ApplyResult{
		{Disposition: NotCommitted, Epoch: 7, StateKnown: true, CleanupPending: true},
		{Disposition: Committed, Epoch: 8, StateKnown: true, CleanupPending: true},
		{Disposition: Unchanged, Epoch: 8, StateKnown: true},
	} {
		engine.result = outcome
		engine.applyCalls = 0
		result, err := ReconcileNativePolicySnapshot(t.Context(), engine, []policy.NativeNetworkPolicy{nativeDefaultDenyPolicy()}, input)
		if !errors.Is(err, applyErr) || result.Apply != outcome {
			t.Fatalf("application = %+v, %v, want %+v with wrapped engine failure", result.Apply, err, outcome)
		}
		if len(result.PolicySet.Subjects) != 1 || engine.applyCalls != 1 {
			t.Fatalf("result = %#v, Apply calls = %d; want compiled candidate and one Apply", result, engine.applyCalls)
		}
	}
}

func TestReconcileNativePolicySnapshotRejectsMissingInputs(t *testing.T) {
	//nolint:staticcheck // Intentionally exercise defensive handling of a nil context.
	if _, err := ReconcileNativePolicySnapshot(nil, &recordingNativeEngine{}, nil, ResolutionSnapshot{}); err == nil {
		t.Fatal("ReconcileNativePolicySnapshot accepted a nil context")
	}
	if _, err := ReconcileNativePolicySnapshot(context.Background(), nil, nil, ResolutionSnapshot{}); err == nil {
		t.Fatal("ReconcileNativePolicySnapshot accepted a nil engine")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	engine := &recordingNativeEngine{}
	if _, err := ReconcileNativePolicySnapshot(ctx, engine, nil, ResolutionSnapshot{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled reconciliation error = %v, want context.Canceled", err)
	}
	if engine.applyCalls != 0 {
		t.Fatalf("engine Apply calls = %d, want 0 for a canceled context", engine.applyCalls)
	}
}

func nativeDefaultDenyPolicy() policy.NativeNetworkPolicy {
	policyTypes := []networkingv1.PolicyType{"Ingress"}
	return policy.NativeNetworkPolicy{
		NetworkPolicy: &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "deny-api-ingress",
			},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
				PolicyTypes: policyTypes,
			},
		}}
}

func TestReconcileNativePolicySnapshotPartialResolutionBySelection(t *testing.T) {
	input := ResolutionSnapshot{
		Owners: map[uint64]WorkloadIdentity{42: testOwner(42)},
		ResolutionInput: policy.ResolutionInput{
			NodeIPs:    []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Namespaces: []policy.ResolvedNamespace{{Name: "default"}},
			Pods: []policy.ResolvedPod{
				{Name: "api", Local: true, Labels: map[string]string{"app": "api"}, CgroupIDs: []uint64{42}},
				{Name: "worker", Local: true, CgroupIDs: []uint64{30}, CgroupResolutionFailure: policy.CgroupResolutionFailureNotFound},
			},
		},
	}
	input.Owners[30] = testOwner(30)
	engine := &recordingNativeEngine{}
	policies := []policy.NativeNetworkPolicy{nativeDefaultDenyPolicy()}
	if _, err := ReconcileNativePolicySnapshot(t.Context(), engine, policies, input); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(engine.applied.ClassifiedCgroups, []uint64{30, 42}) || len(engine.applied.Subjects) != 1 || engine.applied.Subjects[0].CgroupID != 42 {
		t.Fatalf("unselected worker should contribute only its resolved classification: %+v", engine.applied)
	}
	input.Pods[1].Labels = map[string]string{"app": "api"}
	_, err := ReconcileNativePolicySnapshot(t.Context(), engine, policies, input)
	var resolution policy.ResolutionError
	if !errors.As(err, &resolution) || engine.applyCalls != 1 {
		t.Fatalf("selected partial worker: err = %v, total applies = %d", err, engine.applyCalls)
	}
}

func TestNativeCandidateMatchesCompiledSlotAndResolvedOwners(t *testing.T) {
	policies := []policy.NativeNetworkPolicy{nativeDefaultDenyPolicy()}
	input := ResolutionSnapshot{
		ResolutionInput: policy.ResolutionInput{
			NodeIPs:    []netip.Addr{netip.MustParseAddr("192.0.2.10")},
			Namespaces: []policy.ResolvedNamespace{{Name: "default"}},
			Pods: []policy.ResolvedPod{
				{Name: "api", Local: true, Labels: map[string]string{"app": "api"}, CgroupIDs: []uint64{42, 12, 42}, PodIPs: []netip.Addr{netip.MustParseAddr("10.1.1.1")}},
				{Name: "worker", Local: true, CgroupIDs: []uint64{30}},
				{Name: "remote", CgroupIDs: []uint64{91}},
				{Name: "host", Local: true, HostNetwork: true, CgroupIDs: []uint64{92}},
			},
		},
		Owners: map[uint64]WorkloadIdentity{12: testOwner(12), 30: testOwner(30), 42: testOwner(42)},
	}
	// Compare the slot to the pre-candidate pipeline, which classified
	// every distinct local ordinary ID after compilation.
	baseline, err := policy.CompileNativePolicies(policies, input.ResolutionInput)
	if err != nil {
		t.Fatal(err)
	}
	baseline.PolicySet.ClassifiedCgroups = []uint64{12, 30, 42}
	want, err := encodePolicySet(0, baseline.PolicySet)
	if err != nil {
		t.Fatal(err)
	}
	engine := &recordingNativeEngine{}
	if _, err := ReconcileNativePolicySnapshot(t.Context(), engine, policies, input); err != nil {
		t.Fatal(err)
	}
	got, err := encodePolicySet(0, engine.applied)
	if err != nil {
		t.Fatal(err)
	}
	if !equalEncodedPolicySets(got, want) || len(engine.owners) != 3 {
		t.Fatalf("slot = %+v, want %+v, owners = %+v", got, want, engine.owners)
	}
	for _, id := range baseline.PolicySet.ClassifiedCgroups {
		if engine.owners[id] != testOwner(id) {
			t.Fatalf("owner for %d = %+v", id, engine.owners[id])
		}
	}
}

func TestNativeCandidateValidatesUnselectedOwnersBeforeApply(t *testing.T) {
	for name, change := range map[string]func(*WorkloadIdentity){
		"wrong id":             func(o *WorkloadIdentity) { o.CgroupID++ },
		"missing device":       func(o *WorkloadIdentity) { o.Device = 0 },
		"missing runtime UID":  func(o *WorkloadIdentity) { o.PodUID = "" },
		"short container ID":   func(o *WorkloadIdentity) { o.ContainerID = "a" },
		"invalid container ID": func(o *WorkloadIdentity) { o.ContainerID = "z" + o.ContainerID[1:] },
		"empty path":           func(o *WorkloadIdentity) { o.Path = "" },
		"absolute path":        func(o *WorkloadIdentity) { o.Path = "/scope" },
		"escaping path":        func(o *WorkloadIdentity) { o.Path = "../scope" },
		"noncanonical path":    func(o *WorkloadIdentity) { o.Path = "a/../scope" },
		"oversize path":        func(o *WorkloadIdentity) { o.Path = strings.Repeat("a", 512) },
	} {
		t.Run(name, func(t *testing.T) {
			owner := testOwner(42)
			change(&owner)
			input := ResolutionSnapshot{
				ResolutionInput: policy.ResolutionInput{
					NodeIPs:    []netip.Addr{netip.MustParseAddr("192.0.2.1")},
					Namespaces: []policy.ResolvedNamespace{{Name: "default"}},
					Pods:       []policy.ResolvedPod{{Name: "worker", Local: true, CgroupIDs: []uint64{42}}},
				},
				Owners: map[uint64]WorkloadIdentity{42: owner},
			}
			engine := &recordingNativeEngine{}
			if _, err := ReconcileNativePolicySnapshot(t.Context(), engine, nil, input); err == nil || engine.applyCalls != 0 {
				t.Fatalf("invalid owner: err=%v calls=%d", err, engine.applyCalls)
			}
		})
	}
}
