//go:build linux

package agent

import (
	"errors"
	"fmt"
	"sort"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/node"
	"github.com/saadshabir/ZTAP/internal/policy"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/labels"
	corelisters "k8s.io/client-go/listers/core/v1"
	networkinglisters "k8s.io/client-go/listers/networking/v1"
)

type snapshotListers struct {
	policies   networkinglisters.NetworkPolicyLister
	pods       corelisters.PodLister
	namespaces corelisters.NamespaceLister
	nodes      corelisters.NodeLister
}

func nativePolicySnapshot(nodeName string, stores snapshotListers, resolver *node.Resolver) ([]policy.NativeNetworkPolicy, enforcer.ResolutionSnapshot, nativeSnapshotTelemetry, error) {
	if resolver == nil {
		return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, errors.New("native policy snapshot resolver is required")
	}
	localNode, err := stores.nodes.Get(nodeName)
	if err != nil {
		return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, fmt.Errorf("get local node %q: %w", nodeName, err)
	}
	namespaces, err := stores.namespaces.List(labels.Everything())
	if err != nil {
		return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, fmt.Errorf("list namespaces: %w", err)
	}
	pods, err := stores.pods.List(labels.Everything())
	if err != nil {
		return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, fmt.Errorf("list pods: %w", err)
	}
	objects, err := stores.policies.List(labels.Everything())
	if err != nil {
		return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, fmt.Errorf("list network policies: %w", err)
	}
	nativePolicies := make([]policy.NativeNetworkPolicy, 0, len(objects))
	for _, object := range objects {
		native, err := nativeNetworkPolicyFromKube(object)
		if err != nil {
			return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, err
		}
		nativePolicies = append(nativePolicies, native)
	}
	sort.Slice(nativePolicies, func(i, j int) bool {
		left, right := nativePolicies[i].ObjectMeta, nativePolicies[j].ObjectMeta
		if left.Namespace != right.Namespace {
			return left.Namespace < right.Namespace
		}
		return left.Name < right.Name
	})

	if err := node.ValidatePacketSocketIsolation(pods); err != nil {
		return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, err
	}
	input, err := resolver.BuildResolutionSnapshot(nodeName, localNode, namespaces, pods)
	if err != nil {
		return nil, enforcer.ResolutionSnapshot{}, nativeSnapshotTelemetry{}, fmt.Errorf("build Kubernetes resolution snapshot: %w", err)
	}
	observedAt, unresolved := resolver.ClassificationObservations()
	return nativePolicies, input, nativeSnapshotTelemetry{
		classificationObservedAt:    observedAt,
		unresolvedRunningContainers: unresolved,
		valid:                       true,
	}, nil
}

func nativeNetworkPolicyFromKube(object *networkingv1.NetworkPolicy) (policy.NativeNetworkPolicy, error) {
	if object == nil {
		return policy.NativeNetworkPolicy{}, errors.New("network policy informer returned a nil object")
	}
	return policy.NativeNetworkPolicy{NetworkPolicy: object, SourceDocument: 1}, nil
}
