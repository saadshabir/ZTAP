package policy

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	utilvalidation "k8s.io/apimachinery/pkg/util/validation"
)

const (
	// NativeNetworkPolicyAPIVersion is the only API version accepted by the
	// streamlined product contract.
	NativeNetworkPolicyAPIVersion = "networking.k8s.io/v1"

	// NativeNetworkPolicyKind and NativeNetworkPolicyListKind are the only
	// resource kinds accepted by the offline validator.
	NativeNetworkPolicyKind     = "NetworkPolicy"
	NativeNetworkPolicyListKind = "NetworkPolicyList"

	// MaxIPBlockExpansion bounds the number of normalized IPv4 prefixes
	// generated from one ipBlock after applying its except entries.
	MaxIPBlockExpansion = 1024

	// MaxNativePolicyBytes bounds the complete offline YAML stream, including
	// lists and multiple documents, before allocating its decoded object tree.
	MaxNativePolicyBytes = 16 << 20

	maxNativeAnnotationsSize = 256 * 1024
)

// NativeNetworkPolicy attaches source coordinates to a read-only Kubernetes
// object. The compiler never defaults or sorts fields on informer objects.
type NativeNetworkPolicy struct {
	*networkingv1.NetworkPolicy
	SourceDocument int
	FieldPrefix    string
}

// NativeValidationError describes invalid or unsupported policy content. It
// intentionally carries a stable field path and source location so the CLI
// can report actionable errors without printing the source document.
type NativeValidationError struct {
	Document  int
	Namespace string
	Name      string
	Field     string
	Message   string
}

func (e NativeValidationError) Error() string {
	document := e.Document
	if document <= 0 {
		document = 1
	}

	location := fmt.Sprintf("document %d", document)
	namespace := strings.TrimSpace(e.Namespace)
	name := strings.TrimSpace(e.Name)
	if namespace != "" || name != "" {
		if namespace == "" {
			namespace = "default"
		}
		if name == "" {
			location += fmt.Sprintf(" (%s)", namespace)
		} else {
			location += fmt.Sprintf(" (%s/%s)", namespace, name)
		}
	}
	if e.Field != "" {
		return fmt.Sprintf("%s: %s: %s", location, e.Field, e.Message)
	}
	return fmt.Sprintf("%s: %s", location, e.Message)
}

// ExitCode lets the CLI distinguish invalid policy content from file or YAML
// decoding failures.
func (NativeValidationError) ExitCode() int { return 1 }

// ValidateNativePolicies validates a decoded set in source order.
func ValidateNativePolicies(policies []NativeNetworkPolicy) error {
	for i := range policies {
		if err := ValidateNativePolicy(&policies[i]); err != nil {
			return err
		}
	}
	return nil
}

// ValidateNativePolicy validates one native policy constructed in Go. Source
// context is optional; decoded file policies retain their document context.
func ValidateNativePolicy(policy *NativeNetworkPolicy) error {
	if policy == nil || policy.NetworkPolicy == nil {
		return NativeValidationError{Document: 1, Field: "document", Message: "must not be nil"}
	}
	document := policy.SourceDocument
	if document <= 0 {
		document = 1
	}
	meta := &policy.ObjectMeta
	invalid := func(path, message string) error {
		return NativeValidationError{Document: document, Namespace: nativePolicyNamespace(policy), Name: policy.Name, Field: policy.FieldPrefix + path, Message: message}
	}
	if strings.TrimSpace(meta.Name) == "" {
		return invalid("metadata.name", "must be provided")
	}
	if errs := utilvalidation.IsDNS1123Subdomain(meta.Name); len(errs) > 0 {
		return invalid("metadata.name", "must be a valid DNS-1123 subdomain")
	}
	if meta.Namespace != "" {
		if errs := utilvalidation.IsDNS1123Label(meta.Namespace); len(errs) > 0 {
			return invalid("metadata.namespace", "must be a valid DNS-1123 label")
		}
	}
	for _, key := range sortedNativeMapKeys(meta.Labels) {
		if errs := utilvalidation.IsQualifiedName(key); len(errs) > 0 {
			return invalid(fmt.Sprintf("metadata.labels[%q]", key), "key must be a valid Kubernetes qualified name")
		}
		if errs := utilvalidation.IsValidLabelValue(meta.Labels[key]); len(errs) > 0 {
			return invalid(fmt.Sprintf("metadata.labels[%q]", key), "value must be a valid Kubernetes label value")
		}
	}
	annotationSize := 0
	for _, key := range sortedNativeMapKeys(meta.Annotations) {
		if errs := utilvalidation.IsQualifiedName(strings.ToLower(key)); len(errs) > 0 {
			return invalid(fmt.Sprintf("metadata.annotations[%q]", key), "key must be a valid Kubernetes qualified name")
		}
		annotationSize += len(key) + len(meta.Annotations[key])
	}
	if annotationSize > maxNativeAnnotationsSize {
		return invalid("metadata.annotations", fmt.Sprintf("must not exceed %d total bytes", maxNativeAnnotationsSize))
	}
	if err := validateNativeSelector(&policy.Spec.PodSelector, "spec.podSelector"); err != nil {
		return invalid(err.Field, err.Message)
	}

	if policy.Spec.PolicyTypes != nil {
		if len(policy.Spec.PolicyTypes) == 0 {
			return invalid("spec.policyTypes", "must include Ingress or Egress when provided")
		}
		seen := make(map[networkingv1.PolicyType]struct{}, len(policy.Spec.PolicyTypes))
		for i, policyType := range policy.Spec.PolicyTypes {
			if policyType != "Ingress" && policyType != "Egress" {
				return invalid(fmt.Sprintf("spec.policyTypes[%d]", i), "must be Ingress or Egress")
			}
			if _, ok := seen[policyType]; ok {
				return invalid(fmt.Sprintf("spec.policyTypes[%d]", i), "must not contain duplicates")
			}
			seen[policyType] = struct{}{}
		}
		if len(policy.Spec.Ingress) > 0 {
			if _, ok := seen["Ingress"]; !ok {
				return invalid("spec.policyTypes", "must include Ingress when ingress rules are present")
			}
		}
		if len(policy.Spec.Egress) > 0 {
			if _, ok := seen["Egress"]; !ok {
				return invalid("spec.policyTypes", "must include Egress when egress rules are present")
			}
		}
	}

	for i, rule := range policy.Spec.Ingress {
		if len(rule.From) == 0 {
			return invalid(fmt.Sprintf("spec.ingress[%d].from", i), "must include at least one explicit peer")
		}
		if len(rule.Ports) == 0 {
			return invalid(fmt.Sprintf("spec.ingress[%d].ports", i), "must include at least one explicit numeric or named destination port")
		}
		for j, peer := range rule.From {
			if err := validateNativePeer(peer); err != nil {
				return invalid(fmt.Sprintf("spec.ingress[%d].from[%d]%s", i, j, err.Field), err.Message)
			}
		}
		for j, port := range rule.Ports {
			if err := validateNativePort(port); err != nil {
				return invalid(fmt.Sprintf("spec.ingress[%d].ports[%d]%s", i, j, err.Field), err.Message)
			}
		}
	}
	for i, rule := range policy.Spec.Egress {
		if len(rule.To) == 0 {
			return invalid(fmt.Sprintf("spec.egress[%d].to", i), "must include at least one explicit peer")
		}
		if len(rule.Ports) == 0 {
			return invalid(fmt.Sprintf("spec.egress[%d].ports", i), "must include at least one explicit numeric or named destination port")
		}
		for j, peer := range rule.To {
			if err := validateNativePeer(peer); err != nil {
				return invalid(fmt.Sprintf("spec.egress[%d].to[%d]%s", i, j, err.Field), err.Message)
			}
		}
		for j, port := range rule.Ports {
			if err := validateNativePort(port); err != nil {
				return invalid(fmt.Sprintf("spec.egress[%d].ports[%d]%s", i, j, err.Field), err.Message)
			}
		}
	}

	return nil
}

func sortedNativeMapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func validateNativeSelector(selector *metav1.LabelSelector, field string) *NativeValidationError {
	if selector == nil {
		return &NativeValidationError{Field: field, Message: "must be provided"}
	}
	if _, err := metav1.LabelSelectorAsSelector(selector); err != nil {
		return &NativeValidationError{Field: field, Message: fmt.Sprintf("invalid selector: %v", err)}
	}
	return nil
}

func validateNativePeer(peer networkingv1.NetworkPolicyPeer) *NativeValidationError {
	hasPod := peer.PodSelector != nil
	hasNamespace := peer.NamespaceSelector != nil
	hasIPBlock := peer.IPBlock != nil
	if !hasPod && !hasNamespace && !hasIPBlock {
		return &NativeValidationError{Message: "must specify podSelector, namespaceSelector, or ipBlock"}
	}
	if hasIPBlock && (hasPod || hasNamespace) {
		return &NativeValidationError{Message: "ipBlock cannot be combined with selectors"}
	}
	if hasPod {
		if err := validateNativeSelector(peer.PodSelector, ".podSelector"); err != nil {
			return err
		}
	}
	if hasNamespace {
		if err := validateNativeSelector(peer.NamespaceSelector, ".namespaceSelector"); err != nil {
			return err
		}
	}
	if hasIPBlock {
		if _, err := ExpandNativeIPBlock(*peer.IPBlock); err != nil {
			return &NativeValidationError{Field: ".ipBlock", Message: err.Error()}
		}
	}
	return nil
}

func portProtocol(port networkingv1.NetworkPolicyPort) corev1.Protocol {
	if port.Protocol == nil || *port.Protocol == "" {
		return corev1.ProtocolTCP
	}
	return *port.Protocol
}

func validateNativePort(port networkingv1.NetworkPolicyPort) *NativeValidationError {
	if protocol := portProtocol(port); protocol != "TCP" && protocol != "UDP" {
		return &NativeValidationError{Field: ".protocol", Message: "must be TCP or UDP"}
	}
	if port.Port != nil && port.Port.Type == intstr.String {
		if port.EndPort != nil {
			return &NativeValidationError{Field: ".endPort", Message: "requires a numeric port"}
		}
		if problems := utilvalidation.IsValidPortName(port.Port.StrVal); len(problems) != 0 {
			return &NativeValidationError{Field: ".port", Message: strings.Join(problems, ", ")}
		}
		return nil
	}
	if port.Port == nil || port.Port.Type != intstr.Int || port.Port.IntVal < 1 || port.Port.IntVal > 65535 {
		return &NativeValidationError{Field: ".port", Message: "must be between 1 and 65535"}
	}
	if port.EndPort != nil {
		if *port.EndPort < 1 || *port.EndPort > 65535 {
			return &NativeValidationError{Field: ".endPort", Message: "must be between 1 and 65535"}
		}
		if *port.EndPort < port.Port.IntVal {
			return &NativeValidationError{Field: ".endPort", Message: "must be greater than or equal to port"}
		}
	}
	return nil
}

// ExpandNativeIPBlock normalizes an IPv4 ipBlock and subtracts its except
// prefixes. The returned prefixes are sorted and deduplicated.
func ExpandNativeIPBlock(block networkingv1.IPBlock) ([]netip.Prefix, error) {
	base, err := netip.ParsePrefix(block.CIDR)
	if err != nil {
		return nil, fmt.Errorf("invalid cidr: %v", err)
	}
	base = base.Masked()
	if !base.Addr().Is4() {
		return nil, errors.New("only IPv4 CIDRs are supported")
	}
	if len(block.Except) == 0 {
		return []netip.Prefix{base}, nil
	}

	type addressRange struct {
		start uint64
		end   uint64
	}

	excluded := make([]addressRange, 0, len(block.Except))
	for i, rawExcept := range block.Except {
		except, err := netip.ParsePrefix(rawExcept)
		if err != nil {
			return nil, fmt.Errorf("except[%d] is invalid: %v", i, err)
		}
		except = except.Masked()
		if !except.Addr().Is4() {
			return nil, fmt.Errorf("except[%d] must be IPv4", i)
		}
		if except.Bits() <= base.Bits() || !base.Contains(except.Addr()) {
			return nil, fmt.Errorf("except[%d] must be within cidr and have a longer prefix", i)
		}
		start, end := nativePrefixRange(except)
		excluded = append(excluded, addressRange{start: start, end: end})
	}

	sort.Slice(excluded, func(i, j int) bool {
		if excluded[i].start != excluded[j].start {
			return excluded[i].start < excluded[j].start
		}
		return excluded[i].end < excluded[j].end
	})
	merged := make([]addressRange, 0, len(excluded))
	for _, current := range excluded {
		if len(merged) == 0 || current.start > merged[len(merged)-1].end+1 {
			merged = append(merged, current)
			continue
		}
		if current.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = current.end
		}
	}

	baseStart, baseEnd := nativePrefixRange(base)
	prefixes := make([]netip.Prefix, 0)
	cursor := baseStart
	for _, current := range merged {
		if cursor < current.start {
			if err := appendNativeRangePrefixes(&prefixes, cursor, current.start-1); err != nil {
				return nil, err
			}
		}
		if current.end == baseEnd {
			cursor = baseEnd + 1
			break
		}
		cursor = current.end + 1
	}
	if cursor <= baseEnd {
		if err := appendNativeRangePrefixes(&prefixes, cursor, baseEnd); err != nil {
			return nil, err
		}
	}

	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Bits() != prefixes[j].Bits() {
			return prefixes[i].Bits() < prefixes[j].Bits()
		}
		return prefixes[i].Addr().Less(prefixes[j].Addr())
	})
	return prefixes, nil
}

func nativePrefixRange(prefix netip.Prefix) (uint64, uint64) {
	address := prefix.Masked().Addr().As4()
	start := uint64(uint32(address[0])<<24 | uint32(address[1])<<16 | uint32(address[2])<<8 | uint32(address[3]))
	size := uint64(1) << uint64(32-prefix.Bits()) // #nosec G115 -- IPv4 prefix bits are always in the inclusive 0..32 range.
	return start, start + size - 1
}

func appendNativeRangePrefixes(prefixes *[]netip.Prefix, start, end uint64) error {
	for start <= end {
		alignment := start & -start
		if start == 0 {
			alignment = uint64(1) << 32
		}
		remaining := end - start + 1
		largestRemaining := uint64(1) << uint(bits.Len64(remaining)-1) // #nosec G115 -- bits.Len64 returns at most 64 for this IPv4 range.
		size := alignment
		if largestRemaining < size {
			size = largestRemaining
		}
		prefixBits := 32 - (bits.Len64(size) - 1)
		value := uint32(start) // #nosec G115 -- start is bounded to the 32-bit IPv4 address space.
		address := netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)})
		*prefixes = append(*prefixes, netip.PrefixFrom(address, prefixBits))
		if len(*prefixes) > MaxIPBlockExpansion {
			return fmt.Errorf("except expansion exceeds %d prefixes", MaxIPBlockExpansion)
		}
		start += size
	}
	return nil
}
