package policy

import (
	"cmp"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"sort"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	// MaxPolicySubjects and MaxPolicyRules are the active-slot limits.
	MaxPolicySubjects = 16_384
	MaxPolicyRules    = 16_384

	// ProtocolTCP and ProtocolUDP are the IP protocol numbers carried by Rule.
	ProtocolTCP uint8 = 6
	ProtocolUDP uint8 = 17
)

// Direction is a bit mask of independently isolated traffic directions.
type Direction uint8

const (
	DirectionEgress Direction = 1 << iota
	DirectionIngress
)

const allDirections = DirectionEgress | DirectionIngress

// Subject is the kernel-neutral state for one selected container cgroup.
type Subject struct {
	CgroupID    uint64
	Isolated    Direction
	Quarantined Direction
	PodIPs      []netip.Addr
}

// Rule is one normalized IPv4 peer, protocol, and destination-port allow.
// Port is the first port in an aligned block of 1 << PortWildcardBits ports.
// A zero PortWildcardBits matches only Port.
type Rule struct {
	CgroupID         uint64
	Direction        Direction
	Peer             netip.Prefix
	Protocol         uint8
	Port             uint16
	PortWildcardBits uint8
}

// PolicySet is the complete candidate passed to the enforcement engine.
// Kubernetes objects intentionally do not cross this boundary.
type PolicySet struct {
	NodeIPs  []netip.Addr
	Subjects []Subject
	Rules    []Rule
	// ClassifiedCgroups explicitly includes verified unisolated workloads.
	// The parent guard releases these identities with the same policy commit.
	ClassifiedCgroups []uint64
}

// ResolvedNamespace is the immutable namespace fact needed for peer matching.
type ResolvedNamespace struct {
	Name   string
	Labels map[string]string
}

// CgroupResolutionFailure is a bounded reason why a running local pod could
// not be mapped to every container cgroup in the caller-owned snapshot. The
// zero value means there was no resolution failure; a pod may still have no
// cgroup IDs while its containers are pending.
type CgroupResolutionFailure uint8

const (
	CgroupResolutionFailureNone CgroupResolutionFailure = iota
	CgroupResolutionFailureNotFound
	CgroupResolutionFailureUnsupportedRuntime
	CgroupResolutionFailureInvalidIdentity
)

// ResolvedPod contains point-in-time pod facts for policy and flow attribution. Pods
// from the whole cluster participate in peer resolution; Local identifies pods
// scheduled to this node, whose resolved cgroups can become subjects.
type ResolvedPod struct {
	Namespace               string
	Name                    string
	UID                     string
	Labels                  map[string]string
	PodIPs                  []netip.Addr
	NamedPorts              map[NamedPort]uint16
	CgroupIDs               []uint64
	CgroupResolutionFailure CgroupResolutionFailure
	Local                   bool
	HostNetwork             bool
}

// NamedPort identifies a Pod's declared destination port by name and protocol.
type NamedPort struct {
	Name     string
	Protocol uint8
}

// ResolutionInput is a point-in-time, kernel-neutral snapshot prepared by the
// Kubernetes layer. The compiler reads but never mutates it.
type ResolutionInput struct {
	NodeIPs    []netip.Addr
	Namespaces []ResolvedNamespace
	Pods       []ResolvedPod
}

// RejectedPolicy is a stable diagnostic for a policy excluded from ordinary
// rule compilation. Selected local subjects are quarantined independently.
type RejectedPolicy struct {
	UID        string
	Document   int
	Namespace  string
	Name       string
	Generation int64
	Field      string
	Message    string
}

// CompileResult contains a complete candidate plus bounded policy diagnostics.
type CompileResult struct {
	PolicySet PolicySet
	Rejected  []RejectedPolicy
}

// CapacityError reports a node-local aggregate that cannot fit in one slot.
type CapacityError struct {
	Resource string
	Observed int
	Allowed  int
}

func (e CapacityError) Error() string {
	return fmt.Sprintf("%s capacity exceeded: observed %d, allowed %d", e.Resource, e.Observed, e.Allowed)
}

// ResolutionError reports malformed or ambiguous immutable input.
type ResolutionError struct {
	// Transient means a running container scope may appear without an API change.
	Transient bool
	Field     string
	Message   string
}

func (e ResolutionError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

type subjectState struct {
	subject Subject
	rules   map[ruleKey]struct{}
}

// ruleKey keeps deduplication keys free of netip.Prefix's IPv6 and zone state.
// Peers have already been resolved to canonical IPv4 prefixes by addRules.
type ruleKey struct {
	peer             [4]byte
	port             uint16
	prefixBits       uint8
	direction        Direction
	protocol         uint8
	portWildcardBits uint8
}

// Each index covers one namespace, or all namespaces for cross-namespace peers.
type podIndex struct {
	pods    []*ResolvedPod
	byLabel map[string]map[string][]*ResolvedPod
}

func indexPods(pods []ResolvedPod, namespace string) *podIndex {
	if namespace != "" {
		// normalizeResolutionInput sorts by namespace, then name.
		start := sort.Search(len(pods), func(i int) bool { return pods[i].Namespace >= namespace })
		pods = pods[start:]
	}
	idx := &podIndex{byLabel: make(map[string]map[string][]*ResolvedPod)}
	for i := range pods {
		pod := &pods[i]
		if namespace != "" && pod.Namespace != namespace {
			break
		}
		if !pod.HostNetwork {
			idx.pods = append(idx.pods, pod)
		}
	}
	return idx
}

func (s *compileState) podCandidates(namespace string, selector *metav1.LabelSelector) []*ResolvedPod {
	if s.podIndexes == nil {
		s.podIndexes = make(map[string]*podIndex)
	}
	idx := s.podIndexes[namespace]
	if idx == nil {
		idx = indexPods(s.input.Pods, namespace)
		s.podIndexes[namespace] = idx
	}
	candidates := idx.pods
	if selector == nil || len(candidates) == 0 {
		return candidates
	}
	for key, value := range selector.MatchLabels {
		byValue, seen := idx.byLabel[key]
		if !seen {
			// Let the caller's full selector handle a key used only once.
			idx.byLabel[key] = nil
			continue
		}
		if byValue == nil {
			byValue = make(map[string][]*ResolvedPod)
			for _, pod := range idx.pods {
				if label, ok := pod.Labels[key]; ok {
					byValue[label] = append(byValue[label], pod)
				}
			}
			idx.byLabel[key] = byValue
		}
		if matches := byValue[value]; len(matches) < len(candidates) {
			candidates = matches
		}
	}
	return candidates
}

type compileState struct {
	podIndexes map[string]*podIndex
	namedByIP  []namedDestination
	input      ResolutionInput
	namespaces map[string]map[string]string
	subjects   map[uint64]*subjectState
	ruleCount  int
	bypasses   int
	rejected   []RejectedPolicy
}

// CompileNativePolicies validates and compiles native NetworkPolicies. A
// rejected policy quarantines only the local subjects and directions it can
// select; accepted policies continue contributing additive state.
func CompileNativePolicies(policies []NativeNetworkPolicy, input ResolutionInput) (CompileResult, error) {
	normalized, namespaces, err := normalizeResolutionInput(input)
	if err != nil {
		return CompileResult{}, err
	}

	state := compileState{
		input:      normalized,
		namespaces: namespaces,
		subjects:   make(map[uint64]*subjectState),
		bypasses:   len(normalized.NodeIPs),
	}
	if observed := state.ruleEntryCount(); observed > MaxPolicyRules {
		return CompileResult{}, CapacityError{Resource: "rule", Observed: observed, Allowed: MaxPolicyRules}
	}

	ordered := append([]NativeNetworkPolicy(nil), policies...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return nativePolicySortKey(ordered[i]) < nativePolicySortKey(ordered[j])
	})

	for i := range ordered {
		if err := state.compilePolicy(&ordered[i]); err != nil {
			return CompileResult{}, err
		}
	}

	set := state.policySet()
	if err := ValidatePolicySet(set); err != nil {
		return CompileResult{}, err
	}

	sort.Slice(state.rejected, func(i, j int) bool {
		left, right := state.rejected[i], state.rejected[j]
		if left.Namespace != right.Namespace {
			return left.Namespace < right.Namespace
		}
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		if left.Document != right.Document {
			return left.Document < right.Document
		}
		return left.Field < right.Field
	})
	return CompileResult{PolicySet: set, Rejected: state.rejected}, nil
}

func normalizeResolutionInput(input ResolutionInput) (ResolutionInput, map[string]map[string]string, error) {
	normalized := ResolutionInput{
		NodeIPs:    make([]netip.Addr, 0, len(input.NodeIPs)),
		Namespaces: append([]ResolvedNamespace(nil), input.Namespaces...),
		Pods:       append([]ResolvedPod(nil), input.Pods...),
	}
	for i, address := range input.NodeIPs {
		if !address.IsValid() {
			return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("nodeIPs[%d]", i), Message: "must be a valid IP address"}
		}
		address = address.Unmap()
		if address.Is4() {
			normalized.NodeIPs = append(normalized.NodeIPs, address)
		}
	}
	normalized.NodeIPs = sortUniqueAddrs(normalized.NodeIPs)
	if len(normalized.NodeIPs) == 0 {
		return ResolutionInput{}, nil, ResolutionError{Field: "nodeIPs", Message: "must contain at least one IPv4 Node address"}
	}

	namespaces := make(map[string]map[string]string, len(normalized.Namespaces))
	// Label maps are only read, so retain them from the immutable input snapshot.
	for i := range normalized.Namespaces {
		namespace := &normalized.Namespaces[i]
		if strings.TrimSpace(namespace.Name) == "" {
			return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("namespaces[%d].name", i), Message: "must not be empty"}
		}
		if previous, exists := namespaces[namespace.Name]; exists && !labels.Equals(labels.Set(previous), labels.Set(namespace.Labels)) {
			return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("namespaces[%q]", namespace.Name), Message: "has conflicting duplicate entries"}
		}
		namespaces[namespace.Name] = namespace.Labels
	}

	podKeys := make(map[string]struct{}, len(normalized.Pods))
	cgroups := make(map[uint64]string)
	for i := range normalized.Pods {
		pod := &normalized.Pods[i]
		if pod.Namespace == "" {
			pod.Namespace = "default"
		}
		if strings.TrimSpace(pod.Name) == "" {
			return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("pods[%d].name", i), Message: "must not be empty"}
		}
		key := pod.Namespace + "/" + pod.Name
		if _, exists := namespaces[pod.Namespace]; !exists {
			return ResolutionInput{}, nil, ResolutionError{
				Field:   fmt.Sprintf("pods[%q].namespace", key),
				Message: "has no matching namespace entry",
			}
		}
		if _, exists := podKeys[key]; exists {
			return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("pods[%q]", key), Message: "has a duplicate entry"}
		}
		podKeys[key] = struct{}{}
		pod.PodIPs = append([]netip.Addr(nil), pod.PodIPs...)
		for j, address := range pod.PodIPs {
			if !address.IsValid() {
				return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("pods[%q].podIPs[%d]", key, j), Message: "must be a valid IP address"}
			}
			pod.PodIPs[j] = address.Unmap()
		}
		pod.PodIPs = sortUniqueAddrs(pod.PodIPs)
		pod.CgroupIDs = uniqueSortedUint64(pod.CgroupIDs)
		if pod.CgroupResolutionFailure > CgroupResolutionFailureInvalidIdentity {
			return ResolutionInput{}, nil, ResolutionError{
				Field:   fmt.Sprintf("pods[%q].cgroupResolutionFailure", key),
				Message: "has an unknown value",
			}
		}
		for j, cgroupID := range pod.CgroupIDs {
			if cgroupID == 0 {
				return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("pods[%q].cgroupIDs[%d]", key, j), Message: "must be non-zero"}
			}
			if owner, exists := cgroups[cgroupID]; exists && owner != key {
				return ResolutionInput{}, nil, ResolutionError{Field: fmt.Sprintf("pods[%q].cgroupIDs[%d]", key, j), Message: "is already owned by " + owner}
			}
			cgroups[cgroupID] = key
		}
	}
	sort.Slice(normalized.Pods, func(i, j int) bool {
		if normalized.Pods[i].Namespace != normalized.Pods[j].Namespace {
			return normalized.Pods[i].Namespace < normalized.Pods[j].Namespace
		}
		return normalized.Pods[i].Name < normalized.Pods[j].Name
	})
	return normalized, namespaces, nil
}

func (s *compileState) compilePolicy(policy *NativeNetworkPolicy) error {
	directions := nativePolicyDirections(policy)
	selected, selectorErr := s.selectedLocalPods(policy)
	validationErr := ValidateNativePolicy(policy)
	if validationErr == nil && selectorErr != nil {
		validationErr = selectorErr
	}
	if validationErr != nil {
		if selectorErr != nil {
			selected = s.localPodsInNamespace(nativePolicyNamespace(policy))
		}
		s.addRejected(policy, validationErr)
		return s.addSelectedSubjects(selected, directions, directions)
	}

	for _, pod := range selected {
		quarantined := Direction(0)
		if podHasIPv6(*pod) {
			quarantined = directions
		}
		if err := s.addSelectedSubjects([]*ResolvedPod{pod}, directions, quarantined); err != nil {
			return err
		}
	}

	if directions&DirectionIngress != 0 {
		for _, rule := range policy.Spec.Ingress {
			if err := s.addRules(policy, selected, DirectionIngress, rule.From, rule.Ports); err != nil {
				return err
			}
		}
	}
	if directions&DirectionEgress != 0 {
		for _, rule := range policy.Spec.Egress {
			if err := s.addRules(policy, selected, DirectionEgress, rule.To, rule.Ports); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *compileState) selectedLocalPods(policy *NativeNetworkPolicy) ([]*ResolvedPod, error) {
	if policy == nil || policy.NetworkPolicy == nil {
		return nil, errors.New("subject selector is unavailable")
	}
	selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
	if err != nil {
		return nil, err
	}
	namespace := nativePolicyNamespace(policy)
	selected := make([]*ResolvedPod, 0)
	for _, pod := range s.podCandidates(namespace, &policy.Spec.PodSelector) {
		if !pod.Local {
			continue
		}
		if selector.Matches(labels.Set(pod.Labels)) {
			selected = append(selected, pod)
		}
	}
	return selected, nil
}

func (s *compileState) localPodsInNamespace(namespace string) []*ResolvedPod {
	result := make([]*ResolvedPod, 0)
	for _, pod := range s.podCandidates(namespace, nil) {
		if pod.Local {
			result = append(result, pod)
		}
	}
	return result
}

func (s *compileState) addSelectedSubjects(pods []*ResolvedPod, isolated, quarantined Direction) error {
	for _, pod := range pods {
		switch pod.CgroupResolutionFailure {
		case CgroupResolutionFailureNone:
		case CgroupResolutionFailureInvalidIdentity:
			return ResolutionError{Field: fmt.Sprintf("pods[%q].cgroupIDs", podKey(*pod)), Message: "contains an invalid workload identity or inaccessible cgroup path"}
		case CgroupResolutionFailureNotFound:
			return ResolutionError{Transient: true,
				Field:   fmt.Sprintf("pods[%q].cgroupIDs", podKey(*pod)),
				Message: "contains a running container whose cgroup could not be resolved",
			}
		case CgroupResolutionFailureUnsupportedRuntime:
			return ResolutionError{
				Field:   fmt.Sprintf("pods[%q].cgroupIDs", podKey(*pod)),
				Message: "contains a running container with an unsupported runtime identity",
			}
		}
		for _, cgroupID := range pod.CgroupIDs {
			entry, exists := s.subjects[cgroupID]
			if !exists {
				// normalizeResolutionInput already checked exclusive cgroup
				// ownership and sorted and deduplicated these addresses.
				var ipv4 []netip.Addr
				for _, address := range pod.PodIPs {
					if address.Is4() {
						ipv4 = append(ipv4, address)
					}
				}
				entry = &subjectState{subject: Subject{CgroupID: cgroupID, PodIPs: ipv4}}
				s.subjects[cgroupID] = entry
				s.bypasses += len(entry.subject.PodIPs)
				if len(s.subjects) > MaxPolicySubjects {
					return CapacityError{Resource: "subject", Observed: len(s.subjects), Allowed: MaxPolicySubjects}
				}
				if observed := s.ruleEntryCount(); observed > MaxPolicyRules {
					return CapacityError{Resource: "rule", Observed: observed, Allowed: MaxPolicyRules}
				}
			}
			entry.subject.Isolated |= isolated
			entry.subject.Quarantined |= quarantined
		}
	}
	return nil
}

func (s *compileState) addRules(policy *NativeNetworkPolicy, subjects []*ResolvedPod, direction Direction, peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) error {
	if len(subjects) == 0 {
		return nil
	}
	namedEgress := direction == DirectionEgress && slices.ContainsFunc(ports, func(port networkingv1.NetworkPolicyPort) bool { return port.Port.Type == intstr.String })
	resolved, err := s.resolvePeers(policy, peers, namedEgress)
	if err != nil {
		return err
	}
	if len(resolved.prefixes) == 0 {
		return nil
	}
	// Take the largest aligned block that fits at each step. A valid 16-bit
	// interval takes at most 30 blocks, even when it spans almost every port.
	for _, port := range ports {
		protocol := ProtocolTCP
		if portProtocol(port) == "UDP" {
			protocol = ProtocolUDP
		}
		if port.Port.Type == intstr.String {
			name := NamedPort{Name: port.Port.StrVal, Protocol: protocol}
			if err := s.addNamedPort(subjects, resolved, direction, name); err != nil {
				return err
			}
			continue
		}
		end := int(port.Port.IntVal)
		if port.EndPort != nil {
			end = int(*port.EndPort)
		}
		for start := int(port.Port.IntVal); start <= end; {
			// ValidateNativePolicy has already bounded both endpoints to 1..65535.
			base := uint16(start) // #nosec G115 -- start is within the validated range.
			wildcardBits := min(bits.TrailingZeros16(base), bits.Len(uint(end-start+1))-1)
			rule := ruleKey{
				direction: direction, protocol: protocol, port: base,
				portWildcardBits: uint8(wildcardBits), // #nosec G115 -- a nonzero 16-bit base has at most 15 trailing zeros.
			}
			if err := s.addPortBlock(subjects, resolved.prefixes, rule); err != nil {
				return err
			}
			start += 1 << wildcardBits
		}
	}
	return nil
}

func (s *compileState) addNamedPort(subjects []*ResolvedPod, peers resolvedRulePeers, direction Direction, name NamedPort) error {
	rule := ruleKey{direction: direction, protocol: name.Protocol}
	if direction == DirectionIngress {
		for _, pod := range subjects {
			if rule.port = pod.NamedPorts[name]; rule.port != 0 {
				if err := s.addPortBlock([]*ResolvedPod{pod}, peers.prefixes, rule); err != nil {
					return err
				}
			}
		}
		return nil
	}
	type destinationPort struct {
		address netip.Prefix
		port    uint16
	}
	seen := make(map[destinationPort]struct{})
	for _, peer := range peers.namedDestinations {
		rule.port = peer.ports[name]
		if rule.port == 0 {
			continue
		}
		destination := destinationPort{address: peer.address, port: rule.port}
		if _, exists := seen[destination]; exists {
			continue
		}
		seen[destination] = struct{}{}
		if err := s.addPortBlock(subjects, []netip.Prefix{peer.address}, rule); err != nil {
			return err
		}
	}
	return nil
}

func (s *compileState) addPortBlock(subjects []*ResolvedPod, prefixes []netip.Prefix, rule ruleKey) error {
	for _, pod := range subjects {
		for _, cgroupID := range pod.CgroupIDs {
			entry := s.subjects[cgroupID]
			if entry.rules == nil {
				entry.rules = make(map[ruleKey]struct{}, min(len(prefixes), MaxPolicyRules))
			}
			for _, prefix := range prefixes {
				rule.peer = prefix.Addr().As4()
				rule.prefixBits = uint8(prefix.Bits()) // #nosec G115 -- resolved prefixes are IPv4.
				if _, exists := entry.rules[rule]; exists {
					continue
				}
				observed := s.ruleEntryCount() + 1
				if observed > MaxPolicyRules {
					return CapacityError{Resource: "rule", Observed: observed, Allowed: MaxPolicyRules}
				}
				entry.rules[rule] = struct{}{}
				s.ruleCount++
			}
		}
	}
	return nil
}

type namedDestination struct {
	address netip.Prefix
	ports   map[NamedPort]uint16
}

type resolvedRulePeers struct {
	prefixes          []netip.Prefix
	namedDestinations []namedDestination
}

func (s *compileState) resolvePeers(policy *NativeNetworkPolicy, peers []networkingv1.NetworkPolicyPeer, namedEgress bool) (resolvedRulePeers, error) {
	var resolved resolvedRulePeers
	var cidrs []netip.Prefix
	for _, peer := range peers {
		if peer.IPBlock != nil {
			prefixes, err := ExpandNativeIPBlock(*peer.IPBlock)
			if err != nil {
				return resolvedRulePeers{}, err
			}
			if namedEgress {
				cidrs = append(cidrs, prefixes...)
			} else {
				resolved.prefixes = append(resolved.prefixes, prefixes...)
			}
			continue
		}

		podSelector := labels.Everything()
		var namespaceSelector labels.Selector
		var err error
		if peer.PodSelector != nil {
			podSelector, err = metav1.LabelSelectorAsSelector(peer.PodSelector)
			if err != nil {
				return resolvedRulePeers{}, err
			}
		}
		if peer.NamespaceSelector != nil {
			namespaceSelector, err = metav1.LabelSelectorAsSelector(peer.NamespaceSelector)
			if err != nil {
				return resolvedRulePeers{}, err
			}
		}

		var policyNamespace string
		if namespaceSelector == nil {
			policyNamespace = nativePolicyNamespace(policy)
		}
		for _, pod := range s.podCandidates(policyNamespace, peer.PodSelector) {
			if !podSelector.Matches(labels.Set(pod.Labels)) {
				continue
			}
			if namespaceSelector != nil {
				namespaceLabels, exists := s.namespaces[pod.Namespace]
				if !exists {
					return resolvedRulePeers{}, ResolutionError{Field: fmt.Sprintf("pods[%q].namespace", podKey(*pod)), Message: "has no matching namespace entry"}
				}
				if !namespaceSelector.Matches(labels.Set(namespaceLabels)) {
					continue
				}
			}
			for _, address := range pod.PodIPs {
				if address.Is4() {
					prefix := netip.PrefixFrom(address, 32)
					resolved.prefixes = append(resolved.prefixes, prefix)
					if namedEgress && len(pod.NamedPorts) != 0 {
						resolved.namedDestinations = append(resolved.namedDestinations, namedDestination{address: prefix, ports: pod.NamedPorts})
					}
				}
			}
		}
	}
	if len(cidrs) != 0 {
		// IP blocks can resolve named ports from any matching Pod. Selector
		// peers must keep their own declarations, even at a shared address.
		cidrs = uniqueSortedPrefixes(cidrs)
		resolved.namedDestinations = s.appendNamedCIDRDestinations(resolved.namedDestinations, cidrs)
		if len(resolved.prefixes) == 0 {
			resolved.prefixes = cidrs
			return resolved, nil
		}
		resolved.prefixes = append(resolved.prefixes, cidrs...)
	}
	resolved.prefixes = uniqueSortedPrefixes(resolved.prefixes)
	return resolved, nil
}

// Keep all declarations at a shared IP. addNamedPort deduplicates by IP
// and resolved port, so distinct port numbers must survive this lookup.
func indexNamedDestinations(pods []ResolvedPod) []namedDestination {
	count := 0
	for i := range pods {
		if !pods[i].HostNetwork && len(pods[i].NamedPorts) != 0 {
			count += len(pods[i].PodIPs)
		}
	}
	index := make([]namedDestination, 0, count)
	for i := range pods {
		pod := &pods[i]
		if pod.HostNetwork || len(pod.NamedPorts) == 0 {
			continue
		}
		for _, address := range pod.PodIPs {
			if address.Is4() {
				index = append(index, namedDestination{address: netip.PrefixFrom(address, 32), ports: pod.NamedPorts})
			}
		}
	}
	slices.SortFunc(index, func(a, b namedDestination) int {
		return a.address.Addr().Compare(b.address.Addr())
	})
	return index
}

func (s *compileState) appendNamedCIDRDestinations(destinations []namedDestination, cidrs []netip.Prefix) []namedDestination {
	// Build once per snapshot, only when an egress IPBlock needs named ports.
	if s.namedByIP == nil {
		s.namedByIP = indexNamedDestinations(s.input.Pods)
	}

	// In network address order, overlapping blocks can only repeat
	// destinations already consumed. Never rescan or append those twice.
	remaining := s.namedByIP
	for _, prefix := range cidrs {
		start := sort.Search(len(remaining), func(i int) bool {
			return !remaining[i].address.Addr().Less(prefix.Addr())
		})
		remaining = remaining[start:]
		end := 0
		for end < len(remaining) && prefix.Contains(remaining[end].address.Addr()) {
			end++
		}
		if len(destinations) == 0 {
			// Borrow the first range. Cap it so appending another range
			// cannot overwrite the index used by subsequent rules.
			destinations = remaining[:end:end]
		} else {
			destinations = append(destinations, remaining[:end]...)
		}
		remaining = remaining[end:]
	}
	return destinations
}

func (s *compileState) addRejected(policy *NativeNetworkPolicy, err error) {
	diagnostic := RejectedPolicy{Document: 1, Namespace: nativePolicyNamespace(policy), Name: nativePolicyName(policy), Message: err.Error()}
	if policy != nil && policy.NetworkPolicy != nil {
		diagnostic.UID = string(policy.UID)
		diagnostic.Generation = policy.Generation
	}
	var validationErr NativeValidationError
	if errors.As(err, &validationErr) {
		diagnostic.Document = validationErr.Document
		if diagnostic.Document <= 0 {
			diagnostic.Document = 1
		}
		if validationErr.Namespace != "" {
			diagnostic.Namespace = validationErr.Namespace
		}
		if validationErr.Name != "" {
			diagnostic.Name = validationErr.Name
		}
		diagnostic.Field = validationErr.Field
		diagnostic.Message = validationErr.Message
	}
	s.rejected = append(s.rejected, diagnostic)
}

func (s *compileState) policySet() PolicySet {
	set := PolicySet{NodeIPs: append([]netip.Addr(nil), s.input.NodeIPs...)}
	if len(s.subjects) > 0 {
		set.Subjects = make([]Subject, 0, len(s.subjects))
	}
	if s.ruleCount > 0 {
		set.Rules = make([]Rule, 0, s.ruleCount)
	}
	for _, entry := range s.subjects {
		set.Subjects = append(set.Subjects, entry.subject)
	}
	slices.SortFunc(set.Subjects, func(a, b Subject) int { return cmp.Compare(a.CgroupID, b.CgroupID) })
	for _, subject := range set.Subjects {
		start := len(set.Rules)
		for key := range s.subjects[subject.CgroupID].rules {
			set.Rules = append(set.Rules, Rule{
				CgroupID: subject.CgroupID, Direction: key.direction,
				Peer:     netip.PrefixFrom(netip.AddrFrom4(key.peer), int(key.prefixBits)),
				Protocol: key.protocol, Port: key.port, PortWildcardBits: key.portWildcardBits,
			})
		}
		slices.SortFunc(set.Rules[start:], compareRules)
	}
	return set
}

// ruleEntryCount returns the active-slot entries consumed by ordinary rules
// and by the documented node/self bypasses. Quarantine lives in subject state,
// so quarantined cgroups consume the same subject entry as isolated cgroups.
func (s *compileState) ruleEntryCount() int {
	return s.ruleCount + s.bypasses
}

func policySetRuleEntryCount(set PolicySet) int {
	count := len(set.Rules) + len(set.NodeIPs)
	for _, subject := range set.Subjects {
		count += len(subject.PodIPs)
	}
	return count
}

// ValidatePolicySet checks the invariants required by the enforcement boundary.
func ValidatePolicySet(set PolicySet) error {
	if len(set.ClassifiedCgroups) > MaxPolicySubjects {
		return CapacityError{Resource: "classifications", Observed: len(set.ClassifiedCgroups), Allowed: MaxPolicySubjects}
	}
	classified := make(map[uint64]bool, len(set.ClassifiedCgroups))
	for _, id := range set.ClassifiedCgroups {
		if id == 0 || classified[id] {
			return ResolutionError{Field: "classifiedCgroups", Message: "must contain unique non-zero cgroup IDs"}
		}
		classified[id] = true
	}
	if len(set.NodeIPs) == 0 {
		return ResolutionError{Field: "nodeIPs", Message: "must contain at least one IPv4 Node address"}
	}
	for i, address := range set.NodeIPs {
		if !address.IsValid() || !address.Is4() {
			return ResolutionError{Field: fmt.Sprintf("nodeIPs[%d]", i), Message: "must be IPv4"}
		}
	}
	subjects := make(map[uint64]struct{}, len(set.Subjects))
	for i, subject := range set.Subjects {
		invalid := func(field, message string) error {
			return ResolutionError{Field: fmt.Sprintf("subjects[%d].%s", i, field), Message: message}
		}
		if subject.CgroupID == 0 {
			return invalid("cgroupID", "must be non-zero")
		}
		if subject.Isolated == 0 || subject.Isolated&^allDirections != 0 {
			return invalid("isolated", "must contain only ingress or egress bits")
		}
		if subject.Quarantined&^subject.Isolated != 0 {
			return invalid("quarantined", "must be a subset of isolated")
		}
		if _, exists := subjects[subject.CgroupID]; exists {
			return invalid("cgroupID", "must be unique")
		}
		subjects[subject.CgroupID] = struct{}{}
		for j, address := range subject.PodIPs {
			if !address.IsValid() || !address.Is4() {
				return ResolutionError{Field: fmt.Sprintf("subjects[%d].podIPs[%d]", i, j), Message: "must be IPv4"}
			}
		}
	}
	for i, rule := range set.Rules {
		invalid := func(field, message string) error {
			return ResolutionError{Field: fmt.Sprintf("rules[%d].%s", i, field), Message: message}
		}
		if _, exists := subjects[rule.CgroupID]; !exists {
			return invalid("cgroupID", "must reference a subject")
		}
		if rule.Direction != DirectionIngress && rule.Direction != DirectionEgress {
			return invalid("direction", "must be exactly ingress or egress")
		}
		if !rule.Peer.IsValid() || !rule.Peer.Addr().Is4() {
			return invalid("peer", "must be an IPv4 prefix")
		}
		if rule.Protocol != ProtocolTCP && rule.Protocol != ProtocolUDP {
			return invalid("protocol", "must be TCP or UDP")
		}
		if rule.Port == 0 {
			return invalid("port", "must be non-zero")
		}
		if int(rule.PortWildcardBits) > bits.TrailingZeros16(rule.Port) {
			return invalid("portWildcardBits", "must describe a block aligned at port")
		}
	}
	if len(set.Subjects) > MaxPolicySubjects {
		return CapacityError{Resource: "subject", Observed: len(set.Subjects), Allowed: MaxPolicySubjects}
	}
	if observed := policySetRuleEntryCount(set); observed > MaxPolicyRules {
		return CapacityError{Resource: "rule", Observed: observed, Allowed: MaxPolicyRules}
	}
	return nil
}

func nativePolicyDirections(policy *NativeNetworkPolicy) Direction {
	if policy == nil || policy.NetworkPolicy == nil {
		return allDirections
	}
	if policy.Spec.PolicyTypes == nil {
		directions := DirectionIngress
		if len(policy.Spec.Egress) > 0 {
			directions |= DirectionEgress
		}
		return directions
	}
	var directions Direction
	for _, policyType := range policy.Spec.PolicyTypes {
		switch policyType {
		case "Ingress":
			directions |= DirectionIngress
		case "Egress":
			directions |= DirectionEgress
		}
	}
	if len(policy.Spec.Ingress) > 0 {
		directions |= DirectionIngress
	}
	if len(policy.Spec.Egress) > 0 {
		directions |= DirectionEgress
	}
	if directions == 0 {
		return allDirections
	}
	return directions
}

func nativePolicyNamespace(policy *NativeNetworkPolicy) string {
	if policy != nil && policy.NetworkPolicy != nil && policy.Namespace != "" {
		return policy.Namespace
	}
	return "default"
}

func nativePolicyName(policy *NativeNetworkPolicy) string {
	if policy != nil && policy.NetworkPolicy != nil {
		return policy.Name
	}
	return ""
}

func nativePolicySortKey(policy NativeNetworkPolicy) string {
	return nativePolicyNamespace(&policy) + "\x00" + nativePolicyName(&policy) + fmt.Sprintf("\x00%010d\x00%s", policy.SourceDocument, policy.FieldPrefix)
}

func podHasIPv6(pod ResolvedPod) bool {
	for _, address := range pod.PodIPs {
		if address.Is6() {
			return true
		}
	}
	return false
}

func podKey(pod ResolvedPod) string { return pod.Namespace + "/" + pod.Name }

func sortUniqueAddrs(values []netip.Addr) []netip.Addr {
	slices.SortFunc(values, netip.Addr.Compare)
	return slices.Compact(values)
}

// uniqueSortedPrefixes normalizes a private peer slice in place.
func uniqueSortedPrefixes(result []netip.Prefix) []netip.Prefix {
	for i, value := range result {
		result[i] = value.Masked()
	}
	slices.SortFunc(result, func(left, right netip.Prefix) int {
		if order := left.Addr().Compare(right.Addr()); order != 0 {
			return order
		}
		return left.Bits() - right.Bits()
	})
	return slices.Compact(result)
}

func uniqueSortedUint64(values []uint64) []uint64 {
	result := make([]uint64, len(values))
	copy(result, values)
	slices.Sort(result)
	return slices.Compact(result)
}

func compareRules(left, right Rule) int {
	if left.CgroupID != right.CgroupID {
		return cmp.Compare(left.CgroupID, right.CgroupID)
	}
	if left.Direction != right.Direction {
		return cmp.Compare(left.Direction, right.Direction)
	}
	if order := left.Peer.Addr().Compare(right.Peer.Addr()); order != 0 {
		return order
	}
	if left.Peer.Bits() != right.Peer.Bits() {
		return cmp.Compare(left.Peer.Bits(), right.Peer.Bits())
	}
	if left.Protocol != right.Protocol {
		return cmp.Compare(left.Protocol, right.Protocol)
	}
	if left.Port != right.Port {
		return cmp.Compare(left.Port, right.Port)
	}
	return cmp.Compare(left.PortWildcardBits, right.PortWildcardBits)
}
