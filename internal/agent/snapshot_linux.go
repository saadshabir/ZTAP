//go:build linux

package agent

import (
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/node"
	"github.com/saadshabir/ZTAP/internal/policy"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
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
		left, right := nativePolicies[i].Metadata, nativePolicies[j].Metadata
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
	metadata := &policy.NativeObjectMeta{
		Name:        object.Name,
		Namespace:   object.Namespace,
		Generation:  object.Generation,
		Labels:      maps.Clone(object.Labels),
		Annotations: maps.Clone(object.Annotations),
	}
	spec := &policy.NativeNetworkPolicySpec{
		PodSelector: nativeLabelSelector(object.Spec.PodSelector),
		Ingress:     make([]policy.NativeIngressRule, 0, len(object.Spec.Ingress)),
		Egress:      make([]policy.NativeEgressRule, 0, len(object.Spec.Egress)),
	}
	if object.Spec.PolicyTypes != nil {
		types := make([]string, 0, len(object.Spec.PolicyTypes))
		for _, policyType := range object.Spec.PolicyTypes {
			types = append(types, string(policyType))
		}
		spec.PolicyTypes = &types
	}
	for _, ingress := range object.Spec.Ingress {
		rule := policy.NativeIngressRule{From: make([]policy.NativePeer, 0, len(ingress.From)), Ports: nativePorts(ingress.Ports)}
		for _, peer := range ingress.From {
			rule.From = append(rule.From, nativePeer(peer))
		}
		spec.Ingress = append(spec.Ingress, rule)
	}
	for _, egress := range object.Spec.Egress {
		rule := policy.NativeEgressRule{To: make([]policy.NativePeer, 0, len(egress.To)), Ports: nativePorts(egress.Ports)}
		for _, peer := range egress.To {
			rule.To = append(rule.To, nativePeer(peer))
		}
		spec.Egress = append(spec.Egress, rule)
	}
	return policy.NativeNetworkPolicy{
		APIVersion:     policy.NativeNetworkPolicyAPIVersion,
		Kind:           policy.NativeNetworkPolicyKind,
		Metadata:       metadata,
		Spec:           spec,
		SourceDocument: 1,
	}, nil
}

func nativeLabelSelector(selector metav1.LabelSelector) *policy.NativeLabelSelector {
	result := &policy.NativeLabelSelector{MatchLabels: maps.Clone(selector.MatchLabels), MatchExpressions: make([]policy.NativeLabelSelectorRequirement, 0, len(selector.MatchExpressions))}
	for _, expression := range selector.MatchExpressions {
		result.MatchExpressions = append(result.MatchExpressions, policy.NativeLabelSelectorRequirement{
			Key:      expression.Key,
			Operator: string(expression.Operator),
			Values:   append([]string(nil), expression.Values...),
		})
	}
	return result
}

func nativePeer(peer networkingv1.NetworkPolicyPeer) policy.NativePeer {
	result := policy.NativePeer{}
	if peer.PodSelector != nil {
		result.PodSelector = nativeLabelSelector(*peer.PodSelector)
	}
	if peer.NamespaceSelector != nil {
		result.NamespaceSelector = nativeLabelSelector(*peer.NamespaceSelector)
	}
	if peer.IPBlock != nil {
		result.IPBlock = &policy.NativeIPBlock{CIDR: peer.IPBlock.CIDR, Except: append([]string(nil), peer.IPBlock.Except...)}
	}
	return result
}

func nativePorts(ports []networkingv1.NetworkPolicyPort) []policy.NativePort {
	result := make([]policy.NativePort, 0, len(ports))
	for _, port := range ports {
		protocol := string(corev1.ProtocolTCP)
		if port.Protocol != nil && strings.TrimSpace(string(*port.Protocol)) != "" {
			protocol = string(*port.Protocol)
		}
		native := policy.NativePort{Protocol: protocol}
		if port.Port != nil {
			switch port.Port.Type {
			case intstr.Int:
				native.Port = int(port.Port.IntVal)
			case intstr.String:
				native.PortName = port.Port.StrVal
			}
		}
		if port.EndPort != nil {
			end := int(*port.EndPort)
			native.EndPort = &end
		}
		result = append(result, native)
	}
	return result
}
