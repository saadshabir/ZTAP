package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Keep the output at 2,500 rules while changing how 100 clients find
// their destinations among 5,000 remote Pods in 200 namespaces.
func BenchmarkCompilePeerExpansion(b *testing.B) {
	for _, mode := range []string{"namespace", "named-cidr", "named-cidr-overlap", "named-selector", "overlap"} {
		b.Run(mode, func(b *testing.B) {
			policies, input := peerExpansionFixture(mode)
			b.ReportAllocs()
			for b.Loop() {
				result, err := CompileNativePolicies(policies, input)
				if err != nil || len(result.Rejected) != 0 || len(result.PolicySet.Subjects) != 100 || len(result.PolicySet.Rules) != 2500 {
					b.Fatalf("got %d subjects, %d rules, %d rejections, err=%v", len(result.PolicySet.Subjects), len(result.PolicySet.Rules), len(result.Rejected), err)
				}
			}
		})
	}
}

func peerExpansionFixture(mode string) ([]NativeNetworkPolicy, ResolutionInput) {
	input := basicResolutionInput()
	var policies []NativeNetworkPolicy
	for i := range 100 {
		name := fmt.Sprintf("client-%03d", i)
		labels := map[string]string{"client": name}
		input.Pods = append(input.Pods, ResolvedPod{Namespace: "default", Name: name, Labels: labels, Local: true, CgroupIDs: []uint64{uint64(i + 1)}, PodIPs: []netip.Addr{referencePodIP(i + 1)}})
		target := i + 1
		if mode == "overlap" {
			target = 1
		}
		block := func(suffix string, except ...string) networkingv1.NetworkPolicyPeer {
			return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{
				CIDR: fmt.Sprintf("10.0.%d.%s", target, suffix), Except: except,
			}}
		}
		peers := []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tenant": fmt.Sprintf("ns-%03d", target)}}}}
		port := networkingv1.NetworkPolicyPort{Port: new(intstr.FromString("https"))}
		switch mode {
		case "named-cidr":
			peers = []networkingv1.NetworkPolicyPeer{block("0/24")}
		case "named-cidr-overlap":
			peers = []networkingv1.NetworkPolicyPeer{
				block("24/29"), block("16/28"), block("8/32"), block("0/30"),
				block("0/28", fmt.Sprintf("10.0.%d.8/32", target)),
			}
			if i%2 == 1 {
				port.Protocol = new(corev1.ProtocolUDP)
			}
		case "namespace", "overlap":
			port.Port = new(intstr.FromInt(443))
		}
		rule := networkingv1.NetworkPolicyEgressRule{To: peers, Ports: []networkingv1.NetworkPolicyPort{port}}
		policies = append(policies, nativePolicy("default", name, labels, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{rule}))
	}
	for i := 1; i <= 200; i++ {
		ns := fmt.Sprintf("ns-%03d", i)
		input.Namespaces = append(input.Namespaces, ResolvedNamespace{Name: ns, Labels: map[string]string{"tenant": ns}})
		for j := 1; j <= 25; j++ {
			ports := map[NamedPort]uint16{{Name: "https", Protocol: ProtocolTCP}: uint16(8000 + j)}
			if mode == "named-cidr-overlap" {
				ports[NamedPort{Name: "https", Protocol: ProtocolUDP}] = uint16(9000 + j)
			}
			input.Pods = append(input.Pods, ResolvedPod{Namespace: ns, Name: fmt.Sprintf("server-%02d", j),
				PodIPs: []netip.Addr{referencePodIP(i*256 + j)}, NamedPorts: ports})
		}
	}
	return policies, input
}

// Reference the original CIDRs directly, without prefix expansion or the index.
func TestNamedCIDROverlapMatchesScan(t *testing.T) {
	policies, input := peerExpansionFixture("named-cidr-overlap")
	got, err := CompileNativePolicies(policies, input)
	if err != nil || len(got.Rejected) != 0 {
		t.Fatalf("compile: %v, rejected %v", err, got.Rejected)
	}
	var want []Rule
	for i, policy := range policies {
		rule := policy.Spec.Egress[0]
		proto := ProtocolTCP
		if rule.Ports[0].Protocol != nil {
			proto = ProtocolUDP
		}
		name := NamedPort{Name: "https", Protocol: proto}
		matches := map[netip.Addr]uint16{}
		for _, peer := range rule.To {
			block := mustPrefix(peer.IPBlock.CIDR)
			var except netip.Prefix
			if len(peer.IPBlock.Except) > 0 {
				except = mustPrefix(peer.IPBlock.Except[0])
			}
			for _, pod := range input.Pods {
				ip := pod.PodIPs[0]
				if port := pod.NamedPorts[name]; port != 0 && block.Contains(ip) && !except.Contains(ip) {
					matches[ip] = port
				}
			}
		}
		for ip, port := range matches {
			want = append(want, Rule{CgroupID: uint64(i + 1), Direction: DirectionEgress,
				Peer: netip.PrefixFrom(ip, 32), Protocol: proto, Port: port})
		}
	}
	slices.SortFunc(want, compareRules)
	if len(want) != 2500 || !slices.Equal(got.PolicySet.Rules, want) {
		t.Fatalf("indexed rules differ from reference scan (got %d, want %d)", len(got.PolicySet.Rules), len(want))
	}
}
