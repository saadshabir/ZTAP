//go:build linux

package cli

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/policy"
)

// Informer objects are immutable. Read this cache view directly and copy only
// compiler facts into ResolutionInput; never clone full Kubernetes objects.
func (r *k8sSubjectResolver) buildResolutionSnapshot(nodeName string, node *corev1.Node, namespaces []*corev1.Namespace, pods []*corev1.Pod) (enforcer.ResolutionSnapshot, error) {
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		return enforcer.ResolutionSnapshot{}, errors.New("node name is required to resolve the local policy snapshot")
	}
	if node == nil {
		return enforcer.ResolutionSnapshot{}, fmt.Errorf("local node %q is missing from the policy snapshot", nodeName)
	}
	if node.Name != nodeName {
		return enforcer.ResolutionSnapshot{}, fmt.Errorf("local node snapshot is %q, want %q", node.Name, nodeName)
	}

	input := policy.ResolutionInput{
		NodeIPs:    nodeStatusIPs(node),
		Namespaces: make([]policy.ResolvedNamespace, 0, len(namespaces)),
		Pods:       make([]policy.ResolvedPod, 0, len(pods)),
	}
	for i := range namespaces {
		ns := namespaces[i]
		input.Namespaces = append(input.Namespaces, policy.ResolvedNamespace{
			Name:   ns.Name,
			Labels: copyStringMap(ns.Labels),
		})
	}
	sort.Slice(input.Namespaces, func(i, j int) bool {
		return input.Namespaces[i].Name < input.Namespaces[j].Name
	})

	owners := make(map[uint64]enforcer.WorkloadIdentity)
	activeContainers := make(map[cgroupCacheKey]struct{})
	unresolvedRunning := 0
	observedAt := time.Now()
	for i := range pods {
		pod := pods[i]
		// Terminal Pods retain their labels and IPs in the API even after the
		// runtime releases those addresses. They must never authorize a new
		// workload that subsequently receives the same IP.
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		local := pod.Spec.NodeName == nodeName
		resolved := policy.ResolvedPod{
			Namespace:   pod.Namespace,
			Name:        pod.Name,
			UID:         string(pod.UID),
			Labels:      copyStringMap(pod.Labels),
			PodIPs:      podStatusIPs(pod),
			NamedPorts:  podNamedPorts(pod),
			Local:       local,
			HostNetwork: pod.Spec.HostNetwork,
		}
		if local && !pod.Spec.HostNetwork {
			podCgroups, failure, err := r.resolvePodCgroupsCached(pod, observedAt, activeContainers)
			if err != nil {
				return enforcer.ResolutionSnapshot{}, err
			}
			resolved.CgroupResolutionFailure = failure
			if running := runningContainerWithIDCount(pod); running > len(podCgroups) {
				unresolvedRunning += running - len(podCgroups)
			}
			for _, owner := range podCgroups {
				if previous, claimed := owners[owner.CgroupID]; claimed {
					if previous != owner {
						return enforcer.ResolutionSnapshot{}, fmt.Errorf("cgroup ID %d resolved to conflicting workload identities", owner.CgroupID)
					}
					return enforcer.ResolutionSnapshot{}, fmt.Errorf("multiple Pods claim cgroup ID %d", owner.CgroupID)
				}
				owners[owner.CgroupID] = owner
				resolved.CgroupIDs = append(resolved.CgroupIDs, owner.CgroupID)
			}
			sort.Slice(resolved.CgroupIDs, func(i, j int) bool {
				return resolved.CgroupIDs[i] < resolved.CgroupIDs[j]
			})
		}
		input.Pods = append(input.Pods, resolved)
	}
	sort.Slice(input.Pods, func(i, j int) bool {
		if input.Pods[i].Namespace != input.Pods[j].Namespace {
			return input.Pods[i].Namespace < input.Pods[j].Namespace
		}
		return input.Pods[i].Name < input.Pods[j].Name
	})

	// Drop cache entries for containers no longer present in this immutable
	// snapshot. Entries that remain are still identity-checked on every use.
	for key := range r.runningObservedAt {
		if _, active := activeContainers[key]; !active {
			delete(r.runningObservedAt, key)
			delete(r.cgroupCache, key)
		}
	}
	r.unresolvedRunningContainers = unresolvedRunning
	return enforcer.ResolutionSnapshot{ResolutionInput: input, Owners: owners}, nil
}

func podNamedPorts(pod *corev1.Pod) map[policy.NamedPort]uint16 {
	var ports map[policy.NamedPort]uint16
	addContainerPorts := func(container corev1.Container) {
		for _, port := range container.Ports {
			if port.Name == "" || port.ContainerPort < 1 || port.ContainerPort > 65535 {
				continue
			}
			var protocol uint8
			switch port.Protocol {
			case "", corev1.ProtocolTCP:
				protocol = policy.ProtocolTCP
			case corev1.ProtocolUDP:
				protocol = policy.ProtocolUDP
			default:
				continue
			}
			if ports == nil {
				ports = make(map[policy.NamedPort]uint16)
			}
			key := policy.NamedPort{Name: port.Name, Protocol: protocol}
			if _, exists := ports[key]; !exists {
				ports[key] = uint16(port.ContainerPort) // #nosec G115 -- the port is bounded above.
			}
		}
	}
	for _, container := range pod.Spec.Containers {
		addContainerPorts(container)
	}
	for _, container := range pod.Spec.InitContainers {
		if container.RestartPolicy != nil && *container.RestartPolicy == corev1.ContainerRestartPolicyAlways {
			addContainerPorts(container)
		}
	}
	return ports
}

// classificationObservations returns the first time each resolved cgroup was
// observed as a running container. The native agent uses these timestamps to
// report the watcher gap separately from reconciliation duration.
func (r *k8sSubjectResolver) classificationObservations() (map[uint64]time.Time, int) {
	observed := make(map[uint64]time.Time, len(r.cgroupCache))
	for key, cached := range r.cgroupCache {
		timestamp, ok := r.runningObservedAt[key]
		if !ok || timestamp.IsZero() {
			continue
		}
		if previous, exists := observed[cached.identity.inode]; !exists || timestamp.Before(previous) {
			observed[cached.identity.inode] = timestamp
		}
	}
	return observed, r.unresolvedRunningContainers
}

func nodeStatusIPs(node *corev1.Node) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	addresses := make([]netip.Addr, 0, len(node.Status.Addresses))
	for _, entry := range node.Status.Addresses {
		if entry.Type != corev1.NodeInternalIP && entry.Type != corev1.NodeExternalIP {
			continue
		}
		address, err := netip.ParseAddr(strings.TrimSpace(entry.Address))
		if err != nil || address.Zone() != "" {
			continue
		}
		address = address.Unmap()
		if _, ok := seen[address]; ok {
			continue
		}
		seen[address] = struct{}{}
		addresses = append(addresses, address)
	}
	sort.Slice(addresses, func(i, j int) bool { return addresses[i].Compare(addresses[j]) < 0 })
	return addresses
}

func podStatusIPs(pod *corev1.Pod) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	addresses := make([]netip.Addr, 0, len(pod.Status.PodIPs)+1)
	appendAddress := func(raw string) {
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || address.Zone() != "" {
			return
		}
		address = address.Unmap()
		if _, ok := seen[address]; ok {
			return
		}
		seen[address] = struct{}{}
		addresses = append(addresses, address)
	}
	for _, podIP := range pod.Status.PodIPs {
		appendAddress(podIP.IP)
	}
	appendAddress(pod.Status.PodIP)
	sort.Slice(addresses, func(i, j int) bool { return addresses[i].Compare(addresses[j]) < 0 })
	return addresses
}

func copyStringMap(source map[string]string) map[string]string {
	if len(source) == 0 {
		return nil
	}
	copy := make(map[string]string, len(source))
	for key, value := range source {
		copy[key] = value
	}
	return copy
}
