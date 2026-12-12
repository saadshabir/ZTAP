package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
)

// Construct the API object independently of the offline decoder, including
// API defaults and an empty TypeMeta as returned by an informer.
func TestOfflineAndLivePolicyAgreement(t *testing.T) {
	const document = `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"client","namespace":"apps"},"spec":{"podSelector":{"matchExpressions":[{"key":"role","operator":"In","values":["client","other"]}]},"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8","except":["10.1.0.0/16"]}},{"podSelector":{"matchLabels":{"role":"server"}}}],"ports":[{"port":80,"endPort":90},{"protocol":"UDP","port":"dns"}]}]}}`
	input := ResolutionInput{NodeIPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Namespaces: []ResolvedNamespace{{Name: "apps"}}, Pods: []ResolvedPod{
		{Name: "client", Namespace: "apps", Labels: map[string]string{"role": "client"}, Local: true, CgroupIDs: []uint64{1}},
		{Name: "dns", Namespace: "apps", Labels: map[string]string{"role": "server"}, PodIPs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, NamedPorts: map[NamedPort]uint16{{Name: "dns", Protocol: ProtocolUDP}: 53}},
	}}
	for _, tc := range []struct{ name, old, next, field string }{
		{"defaults and named ports", "", "", ""},
		{"invalid protocol", "UDP", "SCTP", "spec.egress[0].ports[1].protocol"},
		{"invalid range", "90", "79", "spec.egress[0].ports[0].endPort"},
		{"quoted numeric port", `:80,"endPort":90`, `:"80"`, "spec.egress[0].ports[0].port"},
		{"equal exclusion", "10.1.0.0/16", "10.0.0.0/8", "spec.egress[0].to[0].ipBlock"},
		{"invalid subject operator", `"In"`, `"Unknown"`, "spec.podSelector"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(strings.Replace(document, tc.old, tc.next, 1))
			offline, err := DecodeNativePolicies(data)
			if err != nil {
				t.Fatal(err)
			}
			var live networkingv1.NetworkPolicy
			if err := json.Unmarshal(data, &live); err != nil {
				t.Fatal(err)
			}
			live.Kind, live.APIVersion = "", ""
			live.Spec.PolicyTypes = []networkingv1.PolicyType{"Ingress", "Egress"}
			live.Spec.Egress[0].Ports[0].Protocol = new(corev1.ProtocolTCP)
			before := live.DeepCopy()
			got, err := CompileNativePolicies([]NativeNetworkPolicy{{NetworkPolicy: &live, SourceDocument: 1}}, input)
			if err != nil {
				t.Fatal(err)
			}
			want, err := CompileNativePolicies(offline, input)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("live and offline compilation differ: %v, live=%+v offline=%+v", err, got, want)
			}
			if !reflect.DeepEqual(&live, before) {
				t.Fatal("modified informer object")
			}
			err = ValidateNativePolicies(offline)
			if tc.field == "" {
				if err != nil || len(got.Rejected) != 0 || len(got.PolicySet.Rules) == 0 {
					t.Fatalf("expected accepted policy and rules: %v", err)
				}
				return
			}
			var invalid NativeValidationError
			if !errors.As(err, &invalid) || invalid.Field != tc.field || len(got.Rejected) != 1 || got.Rejected[0].Field != tc.field || len(got.PolicySet.Subjects) != 1 || got.PolicySet.Subjects[0].Quarantined != allDirections {
				t.Fatalf("expected rejection and quarantine at %s, got %v %+v", tc.field, err, got)
			}
		})
	}
}

func TestOfflinePortOverflowReportsListPosition(t *testing.T) {
	for _, field := range []string{"port", "endPort"} {
		data := `---
kind: NetworkPolicyList
apiVersion: networking.k8s.io/v1
items:
- metadata: {name: overflow}
  spec:
    podSelector: {}
    ingress:
    - ports:
      - ` + field + `: 4294967297
`
		_, err := DecodeNativePolicies([]byte(data))
		var invalid NativeValidationError
		if !errors.As(err, &invalid) || invalid.Name != "overflow" || invalid.Field != "items[0].spec.ingress[0].ports[0]."+field {
			t.Fatalf("wrong diagnostic: %v", err)
		}
	}
}
