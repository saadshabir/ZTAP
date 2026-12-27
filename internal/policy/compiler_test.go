package policy

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestCompileNativePoliciesExpandsSelectorsPortsAndAdditiveUnion(t *testing.T) {
	policies := []NativeNetworkPolicy{
		nativePolicy("team-a", "web-egress", map[string]string{"app": "web"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{
			{
				To: []networkingv1.NetworkPolicyPeer{
					{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}},
					{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "trusted"}}, PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "dns"}}},
					{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.0/24", Except: []string{"203.0.113.0/25"}}},
				},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}, {Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt(53))}},
			},
		}),
		nativePolicy("team-a", "web-ingress", map[string]string{"app": "web"}, []string{"Ingress"}, []networkingv1.NetworkPolicyIngressRule{
			{
				From:  []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "client"}}}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(8443))}},
			},
		}, nil),
		// An overlapping policy proves that ordinary rules combine as a set.
		nativePolicy("team-a", "web-egress-duplicate", map[string]string{"app": "web"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{
			{
				To:    []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}},
			},
		}),
	}
	input := ResolutionInput{
		NodeIPs: []netip.Addr{mustAddr("192.0.2.10"), mustAddr("192.0.2.10"), mustAddr("2001:db8::10")},
		Namespaces: []ResolvedNamespace{
			{Name: "team-a", Labels: map[string]string{"tenant": "ordinary"}},
			{Name: "trusted", Labels: map[string]string{"tenant": "trusted"}},
		},
		Pods: []ResolvedPod{
			{Namespace: "team-a", Name: "web", Labels: map[string]string{"app": "web"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{22, 21}, Local: true},
			{Namespace: "team-a", Name: "db", Labels: map[string]string{"app": "db"}, PodIPs: []netip.Addr{mustAddr("10.0.0.3")}, CgroupIDs: []uint64{30}, Local: true},
			{Namespace: "team-a", Name: "client", Labels: map[string]string{"app": "client"}, PodIPs: []netip.Addr{mustAddr("10.0.0.4")}},
			{Namespace: "trusted", Name: "dns", Labels: map[string]string{"role": "dns"}, PodIPs: []netip.Addr{mustAddr("10.1.0.53")}},
			{Namespace: "trusted", Name: "wrong-role", Labels: map[string]string{"role": "other"}, PodIPs: []netip.Addr{mustAddr("10.1.0.54")}},
		},
	}

	result, err := CompileNativePolicies(policies, input)
	if err != nil {
		t.Fatalf("CompileNativePolicies failed: %v", err)
	}
	if len(result.Rejected) != 0 {
		t.Fatalf("rejected = %#v, want none", result.Rejected)
	}
	if got, want := result.PolicySet.NodeIPs, []netip.Addr{mustAddr("192.0.2.10")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("node IPs = %v, want %v", got, want)
	}
	if len(result.PolicySet.Subjects) != 2 {
		t.Fatalf("subjects = %#v, want two web cgroups", result.PolicySet.Subjects)
	}
	for _, subject := range result.PolicySet.Subjects {
		if subject.Isolated != DirectionIngress|DirectionEgress || subject.Quarantined != 0 {
			t.Fatalf("subject = %#v, want bidirectional isolation without quarantine", subject)
		}
		if !reflect.DeepEqual(subject.PodIPs, []netip.Addr{mustAddr("10.0.0.2")}) {
			t.Fatalf("subject pod IPs = %v", subject.PodIPs)
		}
	}

	// Per cgroup: ingress client TCP/8443 (1), plus three egress peers across
	// TCP/443 and UDP/53 (6). The overlapping TCP db rule is deduplicated.
	if got, want := len(result.PolicySet.Rules), 14; got != want {
		t.Fatalf("rule count = %d, want %d: %#v", got, want, result.PolicySet.Rules)
	}
	assertRulePresent(t, result.PolicySet, Rule{CgroupID: 21, Direction: DirectionEgress, Peer: mustPrefix("10.0.0.3/32"), Protocol: ProtocolTCP, Port: 443})
	assertRulePresent(t, result.PolicySet, Rule{CgroupID: 21, Direction: DirectionEgress, Peer: mustPrefix("10.1.0.53/32"), Protocol: ProtocolUDP, Port: 53})
	assertRulePresent(t, result.PolicySet, Rule{CgroupID: 21, Direction: DirectionEgress, Peer: mustPrefix("203.0.113.128/25"), Protocol: ProtocolTCP, Port: 443})
	assertRulePresent(t, result.PolicySet, Rule{CgroupID: 21, Direction: DirectionIngress, Peer: mustPrefix("10.0.0.4/32"), Protocol: ProtocolTCP, Port: 8443})
}

func TestCompileNativePoliciesPreservesDistinctRuleFields(t *testing.T) {
	peerCIDRs := []string{"0.0.0.0/0", "10.0.0.0/8", "10.0.0.0/24", "10.0.0.0/32", "255.255.255.255/32"}
	peers := make([]networkingv1.NetworkPolicyPeer, 0, len(peerCIDRs)+1)
	for i := len(peerCIDRs) - 1; i >= 0; i-- {
		peers = append(peers, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: peerCIDRs[i]}})
	}
	// This noncanonical prefix duplicates the /24 peer after normalization.
	peers = append(peers, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.17/24"}})
	ports := []networkingv1.NetworkPolicyPort{
		{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt(1))},
		{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(65535))},
		{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(1))},
		{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(1))},
	}
	policies := []NativeNetworkPolicy{
		nativePolicy("default", "both-directions", map[string]string{"app": "web"}, []string{"Ingress", "Egress"},
			[]networkingv1.NetworkPolicyIngressRule{{From: peers, Ports: ports}},
			[]networkingv1.NetworkPolicyEgressRule{{To: peers, Ports: ports}}),
	}
	overlapping := policies[0]
	overlapping.NetworkPolicy = overlapping.DeepCopy()
	overlapping.Name = "overlapping"
	policies = append(policies, overlapping)
	cgroupIDs := []uint64{1, ^uint64(0)}
	input := basicResolutionInput(ResolvedPod{
		Namespace: "default", Name: "web", Labels: map[string]string{"app": "web"},
		PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: cgroupIDs, Local: true,
	})
	result, err := CompileNativePolicies(policies, input)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(result.Rejected) != 0 {
		t.Fatalf("rejected = %#v, want none", result.Rejected)
	}
	var want []Rule
	for _, cgroupID := range cgroupIDs {
		for _, direction := range []Direction{DirectionEgress, DirectionIngress} {
			for _, cidr := range peerCIDRs {
				for _, transport := range []struct {
					protocol uint8
					port     uint16
				}{{ProtocolTCP, 1}, {ProtocolTCP, 65535}, {ProtocolUDP, 1}} {
					want = append(want, Rule{
						CgroupID: cgroupID, Direction: direction, Peer: mustPrefix(cidr),
						Protocol: transport.protocol, Port: transport.port,
					})
				}
			}
		}
	}
	if !reflect.DeepEqual(result.PolicySet.Rules, want) {
		t.Fatalf("rules = %#v, want %#v", result.PolicySet.Rules, want)
	}
}

func TestCompileNativePoliciesCompactsInclusivePortRanges(t *testing.T) {
	for _, tt := range []struct {
		name       string
		start, end int
		entries    int
	}{
		{"single port", 65535, 65535, 1},
		{"unaligned endpoints", 1025, 1031, 3},
		{"all numeric ports", 1, 65535, 16},
		{"maximum block count", 1, 65534, 30},
	} {
		t.Run(tt.name, func(t *testing.T) {
			peer := networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}
			port := networkingv1.NetworkPolicyPort{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt(tt.start)), EndPort: new(int32(tt.end))}
			policy := nativePolicy("default", "port-range", nil, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{peer}, Ports: []networkingv1.NetworkPolicyPort{port, port},
			}})
			input := basicResolutionInput(ResolvedPod{Namespace: "default", Name: "client", Local: true, CgroupIDs: []uint64{1}})
			result, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, input)
			if err != nil || len(result.Rejected) != 0 {
				t.Fatalf("compile port range: %v, rejected: %+v", err, result.Rejected)
			}
			if got := len(result.PolicySet.Rules); got != tt.entries {
				t.Fatalf("compiled %d entries, want %d", got, tt.entries)
			}
			next := tt.start
			for _, rule := range result.PolicySet.Rules {
				if rule.Direction != DirectionEgress || rule.Protocol != ProtocolUDP || rule.Peer != mustPrefix("0.0.0.0/0") || int(rule.Port) != next {
					t.Fatalf("rule = %+v, want egress UDP block starting at %d", rule, next)
				}
				next += 1 << rule.PortWildcardBits
			}
			if next != tt.end+1 {
				t.Fatalf("blocks end at %d, want %d inclusive", next-1, tt.end)
			}
		})
	}
}

func TestCompileNativePoliciesResolvesNamedPortsOnDestinations(t *testing.T) {
	name := NamedPort{Name: "web", Protocol: ProtocolTCP}
	makePod := func(podName, role, ip string, number uint16) ResolvedPod {
		return ResolvedPod{Namespace: "default", Name: podName, Labels: map[string]string{"role": role},
			PodIPs: []netip.Addr{mustAddr(ip)}, NamedPorts: map[NamedPort]uint16{name: number}}
	}
	first := makePod("client-a", "client", "10.0.0.1", 8443)
	first.Local, first.CgroupIDs = true, []uint64{1}
	second := makePod("client-b", "client", "10.0.0.2", 8444)
	second.Local, second.CgroupIDs = true, []uint64{2}
	wrongProtocol := makePod("udp-peer", "server", "10.0.0.12", 0)
	wrongProtocol.NamedPorts = map[NamedPort]uint16{{Name: "web", Protocol: ProtocolUDP}: 9002}
	input := basicResolutionInput(first, second, wrongProtocol,
		makePod("server-a", "server", "10.0.0.10", 9000), makePod("server-b", "server", "10.0.0.11", 9001),
		makePod("in-cidr", "other", "198.51.100.5", 9443), makePod("excluded", "other", "198.51.100.6", 9444),
		makePod("outside", "other", "203.0.113.5", 9445),
	)
	port := networkingv1.NetworkPolicyPort{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromString(name.Name))}
	policy := nativePolicy("default", "per-destination", map[string]string{"role": "client"}, []string{"Ingress", "Egress"},
		[]networkingv1.NetworkPolicyIngressRule{{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.0/24"}}}, Ports: []networkingv1.NetworkPolicyPort{port}}},
		[]networkingv1.NetworkPolicyEgressRule{
			{To: []networkingv1.NetworkPolicyPeer{
				{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "server"}}},
				{NamespaceSelector: &metav1.LabelSelector{}, PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "server"}}},
				{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.10/32"}},
			}, Ports: []networkingv1.NetworkPolicyPort{port, {Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(80))}}},
			{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "198.51.100.0/24", Except: []string{"198.51.100.6/32"}}}}, Ports: []networkingv1.NetworkPolicyPort{port}},
		},
	)
	result, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, input)
	if err != nil || len(result.Rejected) != 0 {
		t.Fatalf("compile named ports: %v, rejected: %+v", err, result.Rejected)
	}
	if got := len(result.PolicySet.Rules); got != 14 {
		t.Fatalf("rules = %+v, want 14 per-destination entries", result.PolicySet.Rules)
	}
	for _, subject := range []ResolvedPod{first, second} {
		id := subject.CgroupIDs[0]
		assertRulePresent(t, result.PolicySet, Rule{CgroupID: id, Direction: DirectionIngress, Peer: mustPrefix("203.0.113.0/24"), Protocol: ProtocolTCP, Port: subject.NamedPorts[name]})
		for _, peer := range []struct {
			cidr string
			port uint16
		}{
			{"10.0.0.10/32", 9000}, {"10.0.0.11/32", 9001}, {"198.51.100.5/32", 9443},
			{"10.0.0.10/32", 80}, {"10.0.0.11/32", 80}, {"10.0.0.12/32", 80},
		} {
			assertRulePresent(t, result.PolicySet, Rule{CgroupID: id, Direction: DirectionEgress, Peer: mustPrefix(peer.cidr), Protocol: ProtocolTCP, Port: peer.port})
		}
	}
}

func TestNamedCIDRDestinationsAcrossRulesAndSnapshots(t *testing.T) {
	web := NamedPort{Name: "web", Protocol: ProtocolTCP}
	admin := NamedPort{Name: "admin", Protocol: ProtocolTCP}
	server := func(name, ip string, port uint16) ResolvedPod {
		return ResolvedPod{Name: name, PodIPs: []netip.Addr{mustAddr(ip)}, NamedPorts: map[NamedPort]uint16{web: port}}
	}
	input := basicResolutionInput(
		ResolvedPod{Name: "client", Local: true, CgroupIDs: []uint64{1}},
		server("a", "255.255.255.255", 8000),
		server("b", "10.0.0.1", 8001),
		server("c", "10.0.0.0", 8002),
		server("d", "10.0.0.0", 8003),
		server("host", "10.0.0.2", 8004),
		server("v6", "2001:db8::1", 8005),
	)
	input.Pods[2].NamedPorts[admin] = 9001
	input.Pods[5].HostNetwork = true
	block := func(cidr string, except ...string) networkingv1.NetworkPolicyPeer {
		return networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr, Except: except}}
	}
	p := nativePolicy("default", "named", nil, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{
				block("255.255.255.255/32"), block("10.0.0.0/32"),
				block("10.0.0.0/30", "10.0.0.1/32"), block("10.0.0.0/32"),
			},
			Ports: []networkingv1.NetworkPolicyPort{{Port: new(intstr.FromString("web"))}},
		},
		// The first rule skipped this address between two matched ranges.
		// A later rule must still see its original port declaration.
		{
			To:    []networkingv1.NetworkPolicyPeer{block("0.0.0.0/0")},
			Ports: []networkingv1.NetworkPolicyPort{{Port: new(intstr.FromString("admin"))}},
		},
	})
	rule := func(cidr string, port uint16) Rule {
		return Rule{CgroupID: 1, Direction: DirectionEgress, Peer: mustPrefix(cidr), Protocol: ProtocolTCP, Port: port}
	}
	check := func(adminRule Rule) {
		t.Helper()
		got, err := CompileNativePolicies([]NativeNetworkPolicy{p}, input)
		want := []Rule{rule("10.0.0.0/32", 8002), rule("10.0.0.0/32", 8003), adminRule, rule("255.255.255.255/32", 8000)}
		if err != nil || len(got.Rejected) != 0 || !reflect.DeepEqual(got.PolicySet.Rules, want) {
			t.Fatalf("compiled %+v, err=%v, want rules %+v", got, err, want)
		}
	}
	check(rule("10.0.0.1/32", 9001))
	input.Pods[2].PodIPs = []netip.Addr{mustAddr("10.0.0.4")}
	input.Pods[2].NamedPorts[admin] = 9002
	check(rule("10.0.0.4/32", 9002))
}

func TestCompileNativePoliciesDeletionRemovesOnlyDeletedContribution(t *testing.T) {
	dbPolicy := nativePolicy("default", "web-db", map[string]string{"app": "web"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{{
		To:    []networkingv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}}},
		Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}},
	}})
	dnsPolicy := nativePolicy("default", "web-dns", map[string]string{"app": "web"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{{
		To:    []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "198.51.100.53/32"}}},
		Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt(53))}},
	}})
	input := basicResolutionInput(
		ResolvedPod{Namespace: "default", Name: "web", Labels: map[string]string{"app": "web"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{1}, Local: true},
		ResolvedPod{Namespace: "default", Name: "db", Labels: map[string]string{"app": "db"}, PodIPs: []netip.Addr{mustAddr("10.0.0.3")}},
	)

	both, err := CompileNativePolicies([]NativeNetworkPolicy{dbPolicy, dnsPolicy}, input)
	if err != nil {
		t.Fatalf("compile additive policy set: %v", err)
	}
	if len(both.PolicySet.Rules) != 2 {
		t.Fatalf("combined rules = %#v, want two contributions", both.PolicySet.Rules)
	}

	remainingDB, err := CompileNativePolicies([]NativeNetworkPolicy{dbPolicy}, input)
	if err != nil {
		t.Fatalf("compile after DNS policy deletion: %v", err)
	}
	if len(remainingDB.PolicySet.Rules) != 1 {
		t.Fatalf("rules after DNS deletion = %#v, want only DB contribution", remainingDB.PolicySet.Rules)
	}
	assertRulePresent(t, remainingDB.PolicySet, Rule{CgroupID: 1, Direction: DirectionEgress, Peer: mustPrefix("10.0.0.3/32"), Protocol: ProtocolTCP, Port: 443})

	remainingDNS, err := CompileNativePolicies([]NativeNetworkPolicy{dnsPolicy}, input)
	if err != nil {
		t.Fatalf("compile after DB policy deletion: %v", err)
	}
	if len(remainingDNS.PolicySet.Rules) != 1 {
		t.Fatalf("rules after DB deletion = %#v, want only DNS contribution", remainingDNS.PolicySet.Rules)
	}
	assertRulePresent(t, remainingDNS.PolicySet, Rule{CgroupID: 1, Direction: DirectionEgress, Peer: mustPrefix("198.51.100.53/32"), Protocol: ProtocolUDP, Port: 53})

	cleared, err := CompileNativePolicies(nil, input)
	if err != nil {
		t.Fatalf("compile after deleting all policies: %v", err)
	}
	if len(cleared.PolicySet.Subjects) != 0 || len(cleared.PolicySet.Rules) != 0 {
		t.Fatalf("policy deletion left stale state: %#v", cleared.PolicySet)
	}
}

func TestCompileNativePoliciesDefaultDenyAndPolicyTypeDefaulting(t *testing.T) {
	policy := nativePolicy("default", "default-deny", map[string]string{"app": "api"}, nil, nil, nil)
	result, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, basicResolutionInput(
		ResolvedPod{Namespace: "default", Name: "api", Labels: map[string]string{"app": "api"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{1}, Local: true},
	))
	if err != nil {
		t.Fatalf("CompileNativePolicies failed: %v", err)
	}
	if got := result.PolicySet.Subjects[0].Isolated; got != DirectionIngress {
		t.Fatalf("isolated = %d, want ingress", got)
	}
	if len(result.PolicySet.Rules) != 0 {
		t.Fatalf("default deny emitted rules: %#v", result.PolicySet.Rules)
	}
}

func TestCompileNativePoliciesRejectsSelectedCgroupResolutionFailure(t *testing.T) {
	for name, failure := range map[string]CgroupResolutionFailure{
		"not found":           CgroupResolutionFailureNotFound,
		"unsupported runtime": CgroupResolutionFailureUnsupportedRuntime,
		"invalid identity":    CgroupResolutionFailureInvalidIdentity,
	} {
		t.Run(name, func(t *testing.T) {
			input := basicResolutionInput(ResolvedPod{
				Namespace:               "default",
				Name:                    "api",
				Labels:                  map[string]string{"app": "api"},
				CgroupIDs:               []uint64{1},
				CgroupResolutionFailure: failure,
				Local:                   true,
			})

			_, err := CompileNativePolicies([]NativeNetworkPolicy{
				nativePolicy("default", "default-deny", map[string]string{"app": "api"}, nil, nil, nil),
			}, input)
			var resolutionErr ResolutionError
			if !errors.As(err, &resolutionErr) {
				t.Fatalf("error = %T %v, want ResolutionError", err, err)
			}
			if resolutionErr.Field != `pods["default/api"].cgroupIDs` {
				t.Fatalf("resolution error field = %q", resolutionErr.Field)
			}
			if resolutionErr.Transient != (failure == CgroupResolutionFailureNotFound) {
				t.Fatalf("unexpected resolution classification: %+v", resolutionErr)
			}
		})
	}
}

func TestCompileNativePoliciesAllowsPendingAndUnselectedCgroupResolutionFailure(t *testing.T) {
	input := basicResolutionInput(
		ResolvedPod{
			Namespace: "default", Name: "pending", Labels: map[string]string{"app": "api"}, Local: true,
		},
		ResolvedPod{
			Namespace:               "default",
			Name:                    "unselected",
			Labels:                  map[string]string{"app": "other"},
			CgroupResolutionFailure: CgroupResolutionFailureUnsupportedRuntime,
			Local:                   true,
		},
	)

	result, err := CompileNativePolicies([]NativeNetworkPolicy{
		nativePolicy("default", "default-deny", map[string]string{"app": "api"}, nil, nil, nil),
	}, input)
	if err != nil {
		t.Fatalf("CompileNativePolicies failed: %v", err)
	}
	if len(result.PolicySet.Subjects) != 0 {
		t.Fatalf("pending pod produced subjects: %#v", result.PolicySet.Subjects)
	}
}

func TestCompileNativePoliciesQuarantinesOnlyRejectedLocalSubjects(t *testing.T) {
	bad := nativePolicy("default", "bad-ingress", map[string]string{"app": "bad"}, []string{"Ingress"}, []networkingv1.NetworkPolicyIngressRule{
		{From: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "198.51.100.0/24"}}}, Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromString("invalid_port"))}}},
	}, nil)
	bad.UID = "policy-uid"
	bad.Generation = 11
	good := nativePolicy("default", "good-egress", map[string]string{"app": "good"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{
		{To: []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.9/32"}}}, Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}}},
	})
	input := basicResolutionInput(
		ResolvedPod{Namespace: "default", Name: "bad", Labels: map[string]string{"app": "bad"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{1}, Local: true},
		ResolvedPod{Namespace: "default", Name: "good", Labels: map[string]string{"app": "good"}, PodIPs: []netip.Addr{mustAddr("10.0.0.3")}, CgroupIDs: []uint64{2}, Local: true},
		ResolvedPod{Namespace: "default", Name: "remote-bad", Labels: map[string]string{"app": "bad"}, PodIPs: []netip.Addr{mustAddr("10.0.1.2")}},
	)

	result, err := CompileNativePolicies([]NativeNetworkPolicy{bad, good}, input)
	if err != nil {
		t.Fatalf("CompileNativePolicies failed: %v", err)
	}
	if len(result.Rejected) != 1 || result.Rejected[0].Name != "bad-ingress" || result.Rejected[0].Field != "spec.ingress[0].ports[0].port" {
		t.Fatalf("rejected = %#v", result.Rejected)
	}
	if result.Rejected[0].UID != "policy-uid" {
		t.Fatalf("missing rejected UID: %+v", result.Rejected[0])
	}
	if result.Rejected[0].Generation != 11 {
		t.Fatalf("rejected generation = %d, want 11", result.Rejected[0].Generation)
	}
	badSubject := subjectByCgroup(t, result.PolicySet, 1)
	if badSubject.Isolated != DirectionIngress || badSubject.Quarantined != DirectionIngress {
		t.Fatalf("bad subject = %#v, want ingress quarantine", badSubject)
	}
	goodSubject := subjectByCgroup(t, result.PolicySet, 2)
	if goodSubject.Isolated != DirectionEgress || goodSubject.Quarantined != 0 {
		t.Fatalf("good subject = %#v, want accepted egress", goodSubject)
	}
	if len(result.PolicySet.Rules) != 1 {
		t.Fatalf("rules = %#v, want unrelated accepted rule", result.PolicySet.Rules)
	}
}

func TestCompileNativePoliciesQuarantinesSelectedIPv6Workload(t *testing.T) {
	policy := nativePolicy("default", "dual-stack", map[string]string{"app": "dual"}, []string{"Ingress", "Egress"}, nil, nil)
	input := basicResolutionInput(ResolvedPod{
		Namespace: "default", Name: "dual", Labels: map[string]string{"app": "dual"},
		PodIPs: []netip.Addr{mustAddr("10.0.0.2"), mustAddr("2001:db8::2")}, CgroupIDs: []uint64{7}, Local: true,
	})
	result, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, input)
	if err != nil {
		t.Fatalf("CompileNativePolicies failed: %v", err)
	}
	subject := subjectByCgroup(t, result.PolicySet, 7)
	if subject.Quarantined != DirectionIngress|DirectionEgress {
		t.Fatalf("quarantined = %d, want both directions", subject.Quarantined)
	}
	if !reflect.DeepEqual(subject.PodIPs, []netip.Addr{mustAddr("10.0.0.2")}) {
		t.Fatalf("kernel-facing pod IPs = %v, want IPv4 only", subject.PodIPs)
	}
}

func TestCompileNativePoliciesUsesNodeAndSelfFactsWithoutServiceSynthesis(t *testing.T) {
	policy := nativePolicy("default", "service-explicit", map[string]string{"app": "client"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{
				{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "server"}}},
				{IPBlock: &networkingv1.IPBlock{CIDR: "10.96.0.10/32"}},
			},
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}},
		},
	})
	input := basicResolutionInput(
		ResolvedPod{Namespace: "default", Name: "client", Labels: map[string]string{"app": "client"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{1}, Local: true},
		ResolvedPod{Namespace: "default", Name: "server", Labels: map[string]string{"app": "server"}, PodIPs: []netip.Addr{mustAddr("10.0.0.3")}},
		ResolvedPod{Namespace: "default", Name: "host-server", Labels: map[string]string{"app": "server"}, PodIPs: []netip.Addr{mustAddr("192.0.2.10")}, CgroupIDs: []uint64{99}, Local: true, HostNetwork: true},
	)
	result, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, input)
	if err != nil {
		t.Fatalf("CompileNativePolicies failed: %v", err)
	}
	if len(result.PolicySet.Subjects) != 1 || result.PolicySet.Subjects[0].CgroupID != 1 {
		t.Fatalf("subjects = %#v, hostNetwork pod must be excluded", result.PolicySet.Subjects)
	}
	if got, want := result.PolicySet.Subjects[0].PodIPs, []netip.Addr{mustAddr("10.0.0.2")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("self-bypass facts = %v, want %v", got, want)
	}
	if got, want := result.PolicySet.NodeIPs, []netip.Addr{mustAddr("192.0.2.10")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("node-bypass facts = %v, want %v", got, want)
	}
	if len(result.PolicySet.Rules) != 2 {
		t.Fatalf("rules = %#v, want backend PodIP plus explicit ClusterIP only", result.PolicySet.Rules)
	}
	assertRulePresent(t, result.PolicySet, Rule{CgroupID: 1, Direction: DirectionEgress, Peer: mustPrefix("10.0.0.3/32"), Protocol: ProtocolTCP, Port: 443})
	assertRulePresent(t, result.PolicySet, Rule{CgroupID: 1, Direction: DirectionEgress, Peer: mustPrefix("10.96.0.10/32"), Protocol: ProtocolTCP, Port: 443})
}

func TestCompileNativePoliciesScopesRepeatedEmptyLabelMatches(t *testing.T) {
	marked := map[string]string{"enabled": ""}
	peer := networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{MatchLabels: marked}}
	acrossNamespaces := peer
	acrossNamespaces.NamespaceSelector = &metav1.LabelSelector{}
	p := nativePolicy("app", "marked", marked, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{
		{To: []networkingv1.NetworkPolicyPeer{peer}, Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(80))}}},
		{To: []networkingv1.NetworkPolicyPeer{acrossNamespaces}, Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(81))}}},
		{To: []networkingv1.NetworkPolicyPeer{acrossNamespaces}, Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(82))}}},
	})
	input := ResolutionInput{
		NodeIPs:    []netip.Addr{mustAddr("192.0.2.1")},
		Namespaces: []ResolvedNamespace{{Name: "app"}, {Name: "app-v2"}},
		Pods: []ResolvedPod{
			{Namespace: "app-v2", Name: "other", Labels: marked, Local: true, CgroupIDs: []uint64{3}, PodIPs: []netip.Addr{mustAddr("10.0.0.3")}},
			{Namespace: "app", Name: "missing", Local: true, CgroupIDs: []uint64{2}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}},
			{Namespace: "app", Name: "selected", Labels: marked, Local: true, CgroupIDs: []uint64{1}, PodIPs: []netip.Addr{mustAddr("10.0.0.1")}},
			{Namespace: "app", Name: "host", Labels: marked, Local: true, HostNetwork: true, PodIPs: []netip.Addr{mustAddr("192.0.2.1")}},
		},
	}
	result, err := CompileNativePolicies([]NativeNetworkPolicy{p}, input)
	if err != nil {
		t.Fatal(err)
	}
	set := result.PolicySet
	if len(result.Rejected) != 0 || len(set.Subjects) != 1 || set.Subjects[0].CgroupID != 1 || len(set.Rules) != 5 {
		t.Fatalf("unexpected compilation result: %+v", result)
	}
	for _, port := range []uint16{80, 81, 82} {
		rule := Rule{CgroupID: 1, Direction: DirectionEgress, Protocol: ProtocolTCP, Port: port, Peer: mustPrefix("10.0.0.1/32")}
		assertRulePresent(t, set, rule)
		if port != 80 {
			rule.Peer = mustPrefix("10.0.0.3/32")
			assertRulePresent(t, set, rule)
		}
	}
}

func TestCompileNativePoliciesIsDeterministicUnderObjectOrdering(t *testing.T) {
	policies := []NativeNetworkPolicy{
		nativePolicy("a", "one", map[string]string{"app": "web"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{{
			To:    []networkingv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tenant", Operator: "In", Values: []string{"trusted"}}}}, PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}}},
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(5432))}},
		}}),
		nativePolicy("a", "two", map[string]string{"app": "web"}, []string{"Ingress"}, []networkingv1.NetworkPolicyIngressRule{{
			From:  []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "198.51.100.0/24", Except: []string{"198.51.100.64/26"}}}},
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolUDP), Port: new(intstr.FromInt(53))}},
		}}, nil),
	}
	input := ResolutionInput{
		NodeIPs:    []netip.Addr{mustAddr("192.0.2.11"), mustAddr("192.0.2.10")},
		Namespaces: []ResolvedNamespace{{Name: "a", Labels: map[string]string{"tenant": "local"}}, {Name: "b", Labels: map[string]string{"tenant": "trusted"}}},
		Pods: []ResolvedPod{
			{Namespace: "a", Name: "web", Labels: map[string]string{"app": "web"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{2, 1}, Local: true},
			{Namespace: "b", Name: "db-2", Labels: map[string]string{"app": "db"}, PodIPs: []netip.Addr{mustAddr("10.1.0.4")}},
			{Namespace: "b", Name: "db-1", Labels: map[string]string{"app": "db"}, PodIPs: []netip.Addr{mustAddr("10.1.0.3")}},
		},
	}
	want, err := CompileNativePolicies(policies, input)
	if err != nil {
		t.Fatalf("baseline compile failed: %v", err)
	}

	for seed := uint64(1); seed <= 25; seed++ {
		shuffledPolicies := append([]NativeNetworkPolicy(nil), policies...)
		shuffledInput := input
		shuffledInput.NodeIPs = append([]netip.Addr(nil), input.NodeIPs...)
		shuffledInput.Namespaces = append([]ResolvedNamespace(nil), input.Namespaces...)
		shuffledInput.Pods = append([]ResolvedPod(nil), input.Pods...)
		rng := rand.New(rand.NewPCG(seed, seed+100))
		rng.Shuffle(len(shuffledPolicies), func(i, j int) { shuffledPolicies[i], shuffledPolicies[j] = shuffledPolicies[j], shuffledPolicies[i] })
		rng.Shuffle(len(shuffledInput.NodeIPs), func(i, j int) {
			shuffledInput.NodeIPs[i], shuffledInput.NodeIPs[j] = shuffledInput.NodeIPs[j], shuffledInput.NodeIPs[i]
		})
		rng.Shuffle(len(shuffledInput.Namespaces), func(i, j int) {
			shuffledInput.Namespaces[i], shuffledInput.Namespaces[j] = shuffledInput.Namespaces[j], shuffledInput.Namespaces[i]
		})
		rng.Shuffle(len(shuffledInput.Pods), func(i, j int) {
			shuffledInput.Pods[i], shuffledInput.Pods[j] = shuffledInput.Pods[j], shuffledInput.Pods[i]
		})

		got, compileErr := CompileNativePolicies(shuffledPolicies, shuffledInput)
		if compileErr != nil {
			t.Fatalf("seed %d compile failed: %v", seed, compileErr)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d produced nondeterministic result\ngot:  %#v\nwant: %#v", seed, got, want)
		}
	}
}

func TestCompileNativePoliciesRejectsPodWithoutNamespaceFacts(t *testing.T) {
	for _, operator := range []string{"NotIn", "DoesNotExist"} {
		t.Run(operator, func(t *testing.T) {
			values := []string(nil)
			if operator == "NotIn" {
				values = []string{"true"}
			}
			policy := nativePolicy("default", "negative-namespace-selector", map[string]string{"app": "client"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					NamespaceSelector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
						Key: "trusted", Operator: metav1.LabelSelectorOperator(operator), Values: values,
					}}},
				}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}},
			}})
			input := ResolutionInput{
				NodeIPs:    []netip.Addr{mustAddr("192.0.2.10")},
				Namespaces: []ResolvedNamespace{{Name: "default"}},
				Pods: []ResolvedPod{
					{Namespace: "default", Name: "client", Labels: map[string]string{"app": "client"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{1}, Local: true},
					{Namespace: "missing", Name: "server", PodIPs: []netip.Addr{mustAddr("10.1.0.2")}},
				},
			}

			_, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, input)
			var resolutionErr ResolutionError
			if !errors.As(err, &resolutionErr) || resolutionErr.Field != `pods["missing/server"].namespace` {
				t.Fatalf("error = %T %v, want missing namespace ResolutionError", err, err)
			}
		})
	}
}

func TestResolvePeersRejectsMissingNamespaceBeforeNegativeSelectorMatch(t *testing.T) {
	for _, operator := range []string{"NotIn", "DoesNotExist"} {
		t.Run(operator, func(t *testing.T) {
			values := []string(nil)
			if operator == "NotIn" {
				values = []string{"true"}
			}
			state := compileState{
				input: ResolutionInput{Pods: []ResolvedPod{{
					Namespace: "missing", Name: "server", PodIPs: []netip.Addr{mustAddr("10.1.0.2")},
				}}},
				namespaces: map[string]map[string]string{},
			}
			policy := nativePolicy("default", "negative-namespace-selector", map[string]string{"app": "client"}, []string{"Egress"}, nil, nil)
			peers := []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key: "trusted", Operator: metav1.LabelSelectorOperator(operator), Values: values,
				}}},
			}}

			_, err := state.resolvePeers(&policy, peers, false)
			var resolutionErr ResolutionError
			if !errors.As(err, &resolutionErr) || resolutionErr.Field != `pods["missing/server"].namespace` {
				t.Fatalf("error = %T %v, want missing namespace ResolutionError", err, err)
			}
		})
	}
}

func TestCompileNativePoliciesCapacityErrors(t *testing.T) {
	t.Run("subjects", func(t *testing.T) {
		pods := make([]ResolvedPod, 0, MaxPolicySubjects+1)
		for i := 1; i <= MaxPolicySubjects+1; i++ {
			pods = append(pods, ResolvedPod{Namespace: "default", Name: "pod-" + netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), Labels: map[string]string{"app": "selected"}, CgroupIDs: []uint64{uint64(i)}, Local: true})
		}
		input := basicResolutionInput(pods...)
		policy := nativePolicy("default", "all", map[string]string{"app": "selected"}, []string{"Ingress"}, nil, nil)
		_, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, input)
		var capacityErr CapacityError
		if !errors.As(err, &capacityErr) || capacityErr.Resource != "subject" || capacityErr.Observed != MaxPolicySubjects+1 {
			t.Fatalf("error = %T %v, want subject CapacityError", err, err)
		}
	})

	t.Run("rules", func(t *testing.T) {
		pods := make([]ResolvedPod, 0, 129)
		for i := 1; i <= 129; i++ {
			pods = append(pods, ResolvedPod{Namespace: "default", Name: "pod-" + netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String(), Labels: map[string]string{"app": "selected"}, CgroupIDs: []uint64{uint64(i)}, Local: true})
		}
		peers := make([]networkingv1.NetworkPolicyPeer, 0, 128)
		for i := 1; i <= 128; i++ {
			peer := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
			peers = append(peers, networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: peer.String() + "/32"}})
		}
		policy := nativePolicy("default", "many", map[string]string{"app": "selected"}, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{{To: peers, Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}}}})
		_, err := CompileNativePolicies([]NativeNetworkPolicy{policy}, basicResolutionInput(pods...))
		var capacityErr CapacityError
		if !errors.As(err, &capacityErr) || capacityErr.Resource != "rule" || capacityErr.Observed != MaxPolicyRules+1 {
			t.Fatalf("error = %T %v, want rule CapacityError", err, err)
		}
	})

	t.Run("node bypasses", func(t *testing.T) {
		nodeIPs := make([]netip.Addr, 0, MaxPolicyRules+1)
		for i := 0; i < MaxPolicyRules+1; i++ {
			nodeIPs = append(nodeIPs, netip.AddrFrom4([4]byte{192, byte(i >> 16), byte(i >> 8), byte(i)}))
		}
		_, err := CompileNativePolicies(nil, ResolutionInput{NodeIPs: nodeIPs})
		var capacityErr CapacityError
		if !errors.As(err, &capacityErr) || capacityErr.Resource != "rule" || capacityErr.Observed != MaxPolicyRules+1 {
			t.Fatalf("error = %T %v, want node-bypass CapacityError", err, err)
		}
	})
}

func TestPolicySetRuleEntryCountIncludesNodeAndSelfBypasses(t *testing.T) {
	set := PolicySet{
		NodeIPs: []netip.Addr{mustAddr("192.0.2.10"), mustAddr("192.0.2.11")},
		Subjects: []Subject{{
			CgroupID: 1,
			PodIPs:   []netip.Addr{mustAddr("10.0.0.2"), mustAddr("10.0.0.3")},
		}},
		Rules: make([]Rule, 3),
	}
	if got, want := policySetRuleEntryCount(set), 7; got != want {
		t.Fatalf("rule entry count = %d, want %d", got, want)
	}
}

func TestValidatePolicySetRejectsQuarantineOutsideIsolation(t *testing.T) {
	err := ValidatePolicySet(PolicySet{
		NodeIPs:  []netip.Addr{mustAddr("192.0.2.10")},
		Subjects: []Subject{{CgroupID: 1, Isolated: DirectionIngress, Quarantined: DirectionEgress}},
	})
	var resolutionErr ResolutionError
	if !errors.As(err, &resolutionErr) || resolutionErr.Field != "subjects[0].quarantined" {
		t.Fatalf("error = %T %v, want quarantine ResolutionError", err, err)
	}
}

func TestValidatePolicySetReportsInvalidEntryFields(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*PolicySet)
		field   string
		message string
	}{
		{"node address", func(set *PolicySet) { set.NodeIPs[0] = mustAddr("2001:db8::1") }, "nodeIPs[0]", "must be IPv4"},
		{"zero cgroup", func(set *PolicySet) { set.Subjects[0].CgroupID = 0 }, "subjects[0].cgroupID", "must be non-zero"},
		{"no isolation", func(set *PolicySet) { set.Subjects[0].Isolated = 0 }, "subjects[0].isolated", "must contain only ingress or egress bits"},
		{"unknown isolation", func(set *PolicySet) { set.Subjects[0].Isolated = Direction(4) }, "subjects[0].isolated", "must contain only ingress or egress bits"},
		{"duplicate cgroup", func(set *PolicySet) { set.Subjects = append(set.Subjects, set.Subjects[0]) }, "subjects[1].cgroupID", "must be unique"},
		{"pod address", func(set *PolicySet) { set.Subjects[0].PodIPs[0] = netip.Addr{} }, "subjects[0].podIPs[0]", "must be IPv4"},
		{"missing subject", func(set *PolicySet) { set.Rules[0].CgroupID = 2 }, "rules[0].cgroupID", "must reference a subject"},
		{"rule direction", func(set *PolicySet) { set.Rules[0].Direction = allDirections }, "rules[0].direction", "must be exactly ingress or egress"},
		{"rule peer", func(set *PolicySet) { set.Rules[0].Peer = netip.Prefix{} }, "rules[0].peer", "must be an IPv4 prefix"},
		{"rule protocol", func(set *PolicySet) { set.Rules[0].Protocol = 1 }, "rules[0].protocol", "must be TCP or UDP"},
		{"rule port", func(set *PolicySet) { set.Rules[0].Port = 0 }, "rules[0].port", "must be non-zero"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			set := PolicySet{
				NodeIPs:  []netip.Addr{mustAddr("192.0.2.10")},
				Subjects: []Subject{{CgroupID: 1, Isolated: DirectionEgress, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}}},
				Rules:    []Rule{{CgroupID: 1, Direction: DirectionEgress, Peer: mustPrefix("203.0.113.0/24"), Protocol: ProtocolTCP, Port: 443}},
			}
			test.mutate(&set)
			var resolutionErr ResolutionError
			if err := ValidatePolicySet(set); !errors.As(err, &resolutionErr) {
				t.Fatalf("error = %v, want ResolutionError", err)
			}
			if resolutionErr.Field != test.field || resolutionErr.Message != test.message {
				t.Fatalf("diagnostic = %#v, want field %q and message %q", resolutionErr, test.field, test.message)
			}
		})
	}
}

func TestCompileNativePoliciesNormalizesWithoutMutatingInput(t *testing.T) {
	policies := []NativeNetworkPolicy{nativePolicy("default", "egress", nil, []string{"Egress"}, nil, []networkingv1.NetworkPolicyEgressRule{{
		To: []networkingv1.NetworkPolicyPeer{
			{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.15/24"}},
			{IPBlock: &networkingv1.IPBlock{CIDR: "203.0.113.0/24"}},
		},
		Ports: []networkingv1.NetworkPolicyPort{{Protocol: new(corev1.ProtocolTCP), Port: new(intstr.FromInt(443))}},
	}})}
	newInput := func() ResolutionInput {
		return ResolutionInput{
			NodeIPs: []netip.Addr{mustAddr("192.0.2.11"), mustAddr("::ffff:192.0.2.10"), mustAddr("192.0.2.10")},
			Namespaces: []ResolvedNamespace{
				{Name: "default", Labels: map[string]string{"tenant": "local"}},
				{Name: "default", Labels: map[string]string{"tenant": "local"}},
			},
			Pods: []ResolvedPod{{
				Name: "web", Local: true, Labels: map[string]string{"app": "web"},
				PodIPs:    []netip.Addr{mustAddr("10.0.0.3"), mustAddr("::ffff:10.0.0.2"), mustAddr("10.0.0.2")},
				CgroupIDs: []uint64{2, 1, 2},
			}},
		}
	}
	input := newInput()
	result, err := CompileNativePolicies(policies, input)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	want := PolicySet{
		NodeIPs: []netip.Addr{mustAddr("192.0.2.10"), mustAddr("192.0.2.11")},
		Subjects: []Subject{
			{CgroupID: 1, Isolated: DirectionEgress, PodIPs: []netip.Addr{mustAddr("10.0.0.2"), mustAddr("10.0.0.3")}},
			{CgroupID: 2, Isolated: DirectionEgress, PodIPs: []netip.Addr{mustAddr("10.0.0.2"), mustAddr("10.0.0.3")}},
		},
		Rules: []Rule{
			{CgroupID: 1, Direction: DirectionEgress, Peer: mustPrefix("203.0.113.0/24"), Protocol: ProtocolTCP, Port: 443},
			{CgroupID: 2, Direction: DirectionEgress, Peer: mustPrefix("203.0.113.0/24"), Protocol: ProtocolTCP, Port: 443},
		},
	}
	if !reflect.DeepEqual(result.PolicySet, want) {
		t.Fatalf("policy set = %#v, want %#v", result.PolicySet, want)
	}
	if !reflect.DeepEqual(input, newInput()) {
		t.Fatalf("compiler mutated resolution input: %#v", input)
	}
	result.PolicySet.NodeIPs[0] = mustAddr("192.0.2.99")
	result.PolicySet.Subjects[0].PodIPs[0] = mustAddr("10.0.0.99")
	if !reflect.DeepEqual(input, newInput()) {
		t.Fatal("compiled addresses alias caller-owned input")
	}
	if !reflect.DeepEqual(result.PolicySet.Subjects[1], want.Subjects[1]) {
		t.Fatal("compiled subjects share mutable address slices")
	}
}

func TestCuratedNativeExamplesValidateAndCompile(t *testing.T) {
	tests := []struct {
		name  string
		input ResolutionInput
		want  PolicySet
	}{
		{
			name: "default-deny.yaml",
			input: basicResolutionInput(
				ResolvedPod{Namespace: "default", Name: "api", Labels: map[string]string{"app": "api"}, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}, CgroupIDs: []uint64{1}, Local: true},
			),
			want: PolicySet{
				NodeIPs:  []netip.Addr{mustAddr("192.0.2.10")},
				Subjects: []Subject{{CgroupID: 1, Isolated: DirectionIngress | DirectionEgress, PodIPs: []netip.Addr{mustAddr("10.0.0.2")}}},
			},
		},
		{
			name: "allow-dns.yaml",
			input: basicResolutionInput(
				ResolvedPod{Namespace: "default", Name: "client", Labels: map[string]string{"app": "client"}, PodIPs: []netip.Addr{mustAddr("10.0.0.3")}, CgroupIDs: []uint64{2}, Local: true},
			),
			want: PolicySet{
				NodeIPs:  []netip.Addr{mustAddr("192.0.2.10")},
				Subjects: []Subject{{CgroupID: 2, Isolated: DirectionEgress, PodIPs: []netip.Addr{mustAddr("10.0.0.3")}}},
				Rules: []Rule{
					{CgroupID: 2, Direction: DirectionEgress, Peer: mustPrefix("10.96.0.10/32"), Protocol: ProtocolTCP, Port: 53},
					{CgroupID: 2, Direction: DirectionEgress, Peer: mustPrefix("10.96.0.10/32"), Protocol: ProtocolUDP, Port: 53},
				},
			},
		},
		{
			name: "web-to-db.yaml",
			input: basicResolutionInput(
				ResolvedPod{Namespace: "default", Name: "web", Labels: map[string]string{"app": "web"}, PodIPs: []netip.Addr{mustAddr("10.0.0.4")}, CgroupIDs: []uint64{3}, Local: true},
				ResolvedPod{Namespace: "default", Name: "db", Labels: map[string]string{"app": "db"}, PodIPs: []netip.Addr{mustAddr("10.0.0.5")}, CgroupIDs: []uint64{4}, Local: true},
			),
			want: PolicySet{
				NodeIPs: []netip.Addr{mustAddr("192.0.2.10")},
				Subjects: []Subject{
					{CgroupID: 3, Isolated: DirectionEgress, PodIPs: []netip.Addr{mustAddr("10.0.0.4")}},
					{CgroupID: 4, Isolated: DirectionIngress, PodIPs: []netip.Addr{mustAddr("10.0.0.5")}},
				},
				Rules: []Rule{
					{CgroupID: 3, Direction: DirectionEgress, Peer: mustPrefix("10.0.0.5/32"), Protocol: ProtocolTCP, Port: 5432},
					{CgroupID: 4, Direction: DirectionIngress, Peer: mustPrefix("10.0.0.4/32"), Protocol: ProtocolTCP, Port: 5432},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "examples", "native", tt.name))
			if err != nil {
				t.Fatalf("read example: %v", err)
			}
			policies, err := LoadNativePoliciesFromBytes(data)
			if err != nil {
				t.Fatalf("validate example: %v", err)
			}
			result, err := CompileNativePolicies(policies, tt.input)
			if err != nil {
				t.Fatalf("compile example: %v", err)
			}
			if len(result.Rejected) != 0 {
				t.Fatalf("example was rejected: %#v", result.Rejected)
			}
			if !reflect.DeepEqual(result.PolicySet, tt.want) {
				t.Fatalf("compiled policy set\ngot:  %#v\nwant: %#v", result.PolicySet, tt.want)
			}
		})
	}
}

func nativePolicy(namespace, name string, subjectLabels map[string]string, policyTypes []string, ingress []networkingv1.NetworkPolicyIngressRule, egress []networkingv1.NetworkPolicyEgressRule) NativeNetworkPolicy {
	var types []networkingv1.PolicyType
	for _, v := range policyTypes {
		types = append(types, networkingv1.PolicyType(v))
	}
	return NativeNetworkPolicy{
		NetworkPolicy: &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: networkingv1.NetworkPolicySpec{
				PodSelector: metav1.LabelSelector{MatchLabels: subjectLabels},
				PolicyTypes: types,
				Ingress:     ingress,
				Egress:      egress,
			},
		}}
}

func basicResolutionInput(pods ...ResolvedPod) ResolutionInput {
	return ResolutionInput{
		NodeIPs:    []netip.Addr{mustAddr("192.0.2.10")},
		Namespaces: []ResolvedNamespace{{Name: "default"}},
		Pods:       pods,
	}
}

func mustAddr(value string) netip.Addr { return netip.MustParseAddr(value) }

func mustPrefix(value string) netip.Prefix { return netip.MustParsePrefix(value) }

func subjectByCgroup(t *testing.T, set PolicySet, cgroupID uint64) Subject {
	t.Helper()
	for _, subject := range set.Subjects {
		if subject.CgroupID == cgroupID {
			return subject
		}
	}
	t.Fatalf("cgroup %d not found in %#v", cgroupID, set.Subjects)
	return Subject{}
}

func assertRulePresent(t *testing.T, set PolicySet, want Rule) {
	t.Helper()
	for _, rule := range set.Rules {
		if rule == want {
			return
		}
	}
	t.Fatalf("rule %#v not found in %#v", want, set.Rules)
}
