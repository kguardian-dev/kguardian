package matcher

import (
	"encoding/json"
	"testing"
	"time"

	v1alpha1 "github.com/kguardian-dev/kguardian/evaluator/pkg/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// fakeLookup is a small in-memory PodLookup + NamespaceLookup for tests.
type fakeLookup struct {
	pods       map[string]*corev1.Pod
	namespaces map[string]map[string]string
}

func newLookup() *fakeLookup {
	return &fakeLookup{
		pods:       map[string]*corev1.Pod{},
		namespaces: map[string]map[string]string{},
	}
}

func (l *fakeLookup) addPod(ns, name string, lbls map[string]string) {
	l.pods[ns+"/"+name] = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: lbls},
	}
}

// addPodAt is addPod for a pod that has to hold an address: the matcher
// takes a named peer to be the peer only when the pod holds the address
// the flow carries on that side.
func (l *fakeLookup) addPodAt(ns, name, ip string, lbls map[string]string) {
	l.pods[ns+"/"+name] = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: lbls},
		Status:     corev1.PodStatus{PodIP: ip, PodIPs: []corev1.PodIP{{IP: ip}}},
	}
}

func (l *fakeLookup) addNamespace(name string, lbls map[string]string) {
	l.namespaces[name] = lbls
}

func (l *fakeLookup) GetPod(ns, name string) *corev1.Pod {
	return l.pods[ns+"/"+name]
}

func (l *fakeLookup) GetNamespaceLabels(name string) map[string]string {
	return l.namespaces[name]
}

// helpers for building common test fixtures
func tcpPort(p int32) networkingv1.NetworkPolicyPort {
	tcp := corev1.ProtocolTCP
	port := intstr.FromInt32(p)
	return networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &port}
}

func tcpPortRange(start, end int32) networkingv1.NetworkPolicyPort {
	tcp := corev1.ProtocolTCP
	port := intstr.FromInt32(start)
	return networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: &port, EndPort: &end}
}

func policy(ns, name string, spec networkingv1.NetworkPolicySpec) *v1alpha1.AuditNetworkPolicy {
	return &v1alpha1.AuditNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       spec,
	}
}

func selectMatchLabels(m map[string]string) metav1.LabelSelector {
	return metav1.LabelSelector{MatchLabels: m}
}

func TestMatch_DefaultDenyIngress_NoRules(t *testing.T) {
	// A policy that selects pod app=web in ns prod with policyTypes
	// [Ingress] and no rules at all. Any ingress flow to that pod
	// should be WouldDeny.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	p := policy("prod", "web-deny-all-ingress", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP, Timestamp: time.Now(),
	}

	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected one WouldDeny verdict, got %#v", got)
	}
	if got[0].Direction != DirectionIngress {
		t.Fatalf("expected Ingress direction, got %s", got[0].Direction)
	}
}

func TestMatch_AllowFromMatchingPodSelector(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPodAt("prod", "client-1", "10.0.0.2", map[string]string{"app": "client", "tier": "frontend"})

	p := policy("prod", "web-allow-frontend", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"tier": "frontend"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		SrcIP:   "10.0.0.2",
		DstPort: 8080, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictAllow {
		t.Fatalf("expected Allow verdict, got %#v", got)
	}
}

func TestMatch_DenyFromNonMatchingPodSelector(t *testing.T) {
	// Same setup as above, but the source pod's labels don't match
	// the rule's podSelector — should be WouldDeny.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("prod", "rogue-1", map[string]string{"app": "rogue"})

	p := policy("prod", "web-allow-frontend", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"tier": "frontend"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "rogue-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny verdict, got %#v", got)
	}
}

func TestMatch_DenyOnPortMismatch(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	p := policy("prod", "web-allow-8080", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			// Empty From → all peers; port-only rule.
			{Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)}},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 9999, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny on port mismatch, got %#v", got)
	}
}

func TestMatch_AllowFromMatchingNamespaceSelector(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPodAt("monitoring", "prom-1", "10.0.1.9", map[string]string{"app": "prometheus"})
	lookup.addNamespace("monitoring", map[string]string{"team": "platform"})

	p := policy("prod", "web-allow-platform-ns", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					{NamespaceSelector: ptrSelector(selectMatchLabels(map[string]string{"team": "platform"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(9090)},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "monitoring", SrcPodName: "prom-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		SrcIP:   "10.0.1.9",
		DstPort: 9090, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictAllow {
		t.Fatalf("expected Allow via namespaceSelector, got %#v", got)
	}
}

func TestMatch_NamespaceSelectorRequiresLabels(t *testing.T) {
	// If the namespace's labels don't match the namespaceSelector,
	// the rule should not allow the flow.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("strangeland", "x-1", map[string]string{"app": "x"})
	lookup.addNamespace("strangeland", map[string]string{"team": "other"})

	p := policy("prod", "web-allow-platform-ns", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					{NamespaceSelector: ptrSelector(selectMatchLabels(map[string]string{"team": "platform"}))},
				},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "strangeland", SrcPodName: "x-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny when namespaceSelector doesn't match, got %#v", got)
	}
}

func TestMatch_NotApplicableWhenSubjectPodInOtherNamespace(t *testing.T) {
	// The policy lives in `prod`; the flow targets a pod in `dev`.
	// Should be NotApplicable.
	lookup := newLookup()
	lookup.addPod("dev", "web-1", map[string]string{"app": "web"})
	lookup.addPod("dev", "client-1", map[string]string{"app": "client"})

	p := policy("prod", "web-deny", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
	})

	flow := Flow{
		SrcPodNamespace: "dev", SrcPodName: "client-1",
		DstPodNamespace: "dev", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictNotApplicable {
		t.Fatalf("expected NotApplicable across namespaces, got %#v", got)
	}
}

func TestMatch_PortRangeWithEndPort(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	p := policy("prod", "web-allow-range", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{Ports: []networkingv1.NetworkPolicyPort{tcpPortRange(8000, 8100)}},
		},
	})

	for _, tc := range []struct {
		port    int32
		verdict Verdict
	}{
		{port: 7999, verdict: VerdictWouldDeny},
		{port: 8000, verdict: VerdictAllow},
		{port: 8050, verdict: VerdictAllow},
		{port: 8100, verdict: VerdictAllow},
		{port: 8101, verdict: VerdictWouldDeny},
	} {
		flow := Flow{
			SrcPodNamespace: "prod", SrcPodName: "client-1",
			DstPodNamespace: "prod", DstPodName: "web-1",
			DstPort: tc.port, Protocol: ProtocolTCP,
		}
		got := Match(flow, p, lookup)
		if got[0].Verdict != tc.verdict {
			t.Errorf("port %d: expected %s, got %s", tc.port, tc.verdict, got[0].Verdict)
		}
	}
}

func TestMatch_EgressDenyByDefault(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("prod", "external-target", map[string]string{"app": "x"})

	p := policy("prod", "web-no-egress", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "web-1",
		DstPodNamespace: "prod", DstPodName: "external-target",
		DstPort: 5432, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny || got[0].Direction != DirectionEgress {
		t.Fatalf("expected WouldDeny on egress, got %#v", got)
	}
}

func TestMatch_PolicyTypesInferredFromRules(t *testing.T) {
	// When PolicyTypes is omitted but Egress rules are present, both
	// Ingress and Egress are evaluated.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPodAt("prod", "db-1", "10.0.0.3", map[string]string{"app": "db"})

	p := policy("prod", "web-allow-db-egress-only", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Egress: []networkingv1.NetworkPolicyEgressRule{
			{
				To: []networkingv1.NetworkPolicyPeer{
					{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"app": "db"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(5432)},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "web-1",
		DstPodNamespace: "prod", DstPodName: "db-1",
		DstIP:   "10.0.0.3",
		DstPort: 5432, Protocol: ProtocolTCP,
	}

	got := Match(flow, p, lookup)
	// Two verdicts: Ingress (NotApplicable — flow targets db-1, not web-1)
	// and Egress (Allow — web-1 is the source).
	if len(got) != 2 {
		t.Fatalf("expected 2 verdicts (inferred PolicyTypes), got %d: %#v", len(got), got)
	}
	var sawAllow, sawNA bool
	for _, r := range got {
		switch r.Verdict {
		case VerdictAllow:
			sawAllow = true
		case VerdictNotApplicable:
			sawNA = true
		}
	}
	if !sawAllow || !sawNA {
		t.Fatalf("expected one Allow and one NotApplicable, got %#v", got)
	}
}

// ptrSelector helps write peer specs cleanly.
func ptrSelector(s metav1.LabelSelector) *metav1.LabelSelector { return &s }

func TestPeerIP_DirectionRouting(t *testing.T) {
	flow := Flow{SrcIP: "10.1.2.3", DstIP: "10.4.5.6"}
	if got := peerIP(flow, DirectionIngress); got != "10.1.2.3" {
		t.Errorf("ingress peer is the source; want 10.1.2.3, got %q", got)
	}
	if got := peerIP(flow, DirectionEgress); got != "10.4.5.6" {
		t.Errorf("egress peer is the destination; want 10.4.5.6, got %q", got)
	}
	// Defensive: an unrecognised Direction must not panic and must
	// return empty (which downstream code treats as no-match).
	if got := peerIP(flow, Direction("Sideways")); got != "" {
		t.Errorf("unknown direction should yield empty string; got %q", got)
	}
}

func TestIpBlockMatches_NilBlock(t *testing.T) {
	if ipBlockMatches("10.0.0.1", nil) {
		t.Error("nil IPBlock must never match")
	}
}

func TestIpBlockMatches_EmptyIP(t *testing.T) {
	// An ingress flow with no recorded source IP should not match an
	// IP-based peer rule. The broker leaves SrcIP unset for many flow
	// types — relying on the rule to deny is critical.
	if ipBlockMatches("", &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}) {
		t.Error("empty IP must never match, even against 0.0.0.0/0")
	}
}

func TestIpBlockMatches_UnparseableIP(t *testing.T) {
	// Garbage in the IP slot must fail closed, not panic.
	if ipBlockMatches("not-an-ip", &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}) {
		t.Error("non-IP string must fail closed")
	}
}

func TestIpBlockMatches_UnparseableCIDR(t *testing.T) {
	// Admission validates CIDR shape, but a corrupted policy lookup or
	// hand-crafted test input shouldn't crash the evaluator.
	if ipBlockMatches("10.0.0.1", &networkingv1.IPBlock{CIDR: "not-a-cidr"}) {
		t.Error("unparseable CIDR must yield no-match")
	}
}

func TestIpBlockMatches_OutsideCIDR(t *testing.T) {
	if ipBlockMatches("192.168.0.1", &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}) {
		t.Error("IP outside CIDR must not match")
	}
}

func TestIpBlockMatches_InsideCIDRNoExcept(t *testing.T) {
	if !ipBlockMatches("10.5.6.7", &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}) {
		t.Error("IP inside CIDR with no Except must match")
	}
}

func TestIpBlockMatches_ExceptOverridesAllow(t *testing.T) {
	block := &networkingv1.IPBlock{
		CIDR:   "10.0.0.0/8",
		Except: []string{"10.5.0.0/16"},
	}
	if ipBlockMatches("10.5.6.7", block) {
		t.Error("IP inside Except must not match even though inside CIDR")
	}
	if !ipBlockMatches("10.6.6.7", block) {
		t.Error("IP outside Except, inside CIDR must match")
	}
}

func TestIpBlockMatches_ExceptIgnoresInvalidEntries(t *testing.T) {
	// One invalid Except entry shouldn't poison the entire match —
	// remaining valid ones must still apply, and a clean valid IP in
	// the CIDR is still considered allowed.
	block := &networkingv1.IPBlock{
		CIDR: "10.0.0.0/8",
		Except: []string{
			"garbage-cidr", // invalid → skipped
			"10.5.0.0/16",  // valid    → excludes
		},
	}
	if ipBlockMatches("10.5.6.7", block) {
		t.Error("valid Except entry should still take effect alongside garbage")
	}
	if !ipBlockMatches("10.6.6.7", block) {
		t.Error("IP outside the valid Except remains allowed")
	}
}

func TestIpBlockMatches_IPv6(t *testing.T) {
	block := &networkingv1.IPBlock{CIDR: "2001:db8::/32"}
	if !ipBlockMatches("2001:db8:1::1", block) {
		t.Error("IPv6 inside CIDR must match")
	}
	if ipBlockMatches("2001:dead::1", block) {
		t.Error("IPv6 outside CIDR must not match")
	}
}

func TestMatch_IPBlockAllow(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})

	p := policy("prod", "web-allow-vpn", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/8"}},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
			},
		},
	})

	flow := Flow{
		// External source: no SrcPodNamespace/Name, only SrcIP.
		DstPodNamespace: "prod", DstPodName: "web-1",
		SrcIP: "10.5.6.7", DstIP: "10.0.0.1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictAllow {
		t.Fatalf("expected Allow via ipBlock CIDR, got %#v", got)
	}
}

func TestMatch_IPBlockExceptDenies(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})

	p := policy("prod", "web-allow-vpn-not-bastion", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					{IPBlock: &networkingv1.IPBlock{
						CIDR:   "10.0.0.0/8",
						Except: []string{"10.5.0.0/16"},
					}},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
			},
		},
	})

	for _, tc := range []struct {
		ip      string
		verdict Verdict
	}{
		{ip: "10.5.6.7", verdict: VerdictWouldDeny},    // in except → denied
		{ip: "10.6.6.7", verdict: VerdictAllow},        // outside except, in cidr → allowed
		{ip: "192.168.1.1", verdict: VerdictWouldDeny}, // outside cidr → denied
	} {
		flow := Flow{
			DstPodNamespace: "prod", DstPodName: "web-1",
			SrcIP: tc.ip, DstPort: 8080, Protocol: ProtocolTCP,
		}
		got := Match(flow, p, lookup)
		if got[0].Verdict != tc.verdict {
			t.Errorf("ip=%s: expected %s, got %s", tc.ip, tc.verdict, got[0].Verdict)
		}
	}
}

func TestMatch_NamedPortAllow(t *testing.T) {
	lookup := newLookup()
	dst := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-1", Labels: map[string]string{"app": "web"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "web", Ports: []corev1.ContainerPort{
					{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP},
				}},
			},
		},
	}
	lookup.pods["prod/web-1"] = dst
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	tcp := corev1.ProtocolTCP
	namedPort := intstr.FromString("http")
	p := policy("prod", "web-allow-named", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: &namedPort},
			}},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictAllow {
		t.Fatalf("expected Allow via named port, got %#v", got)
	}
}

func TestMatch_NamedPortEgress(t *testing.T) {
	// Upstream invariant: NetworkPolicyPort describes the *destination*
	// port of the connection, regardless of direction. For an egress
	// rule from `app=web` to `app=db` on named port "postgres", the
	// db pod (the peer / connection destination) is the one whose
	// containers must declare the name. The web pod's container ports
	// are irrelevant.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	db := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod", Name: "db-1",
			Labels: map[string]string{"app": "db"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "postgres", Ports: []corev1.ContainerPort{
					{Name: "postgres", ContainerPort: 5432, Protocol: corev1.ProtocolTCP},
				}},
			},
		},
		Status: corev1.PodStatus{PodIP: "10.0.0.3", PodIPs: []corev1.PodIP{{IP: "10.0.0.3"}}},
	}
	lookup.pods["prod/db-1"] = db

	tcp := corev1.ProtocolTCP
	namedPort := intstr.FromString("postgres")
	p := policy("prod", "web-egress-db", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		Egress: []networkingv1.NetworkPolicyEgressRule{
			{
				To: []networkingv1.NetworkPolicyPeer{
					{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"app": "db"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{
					{Protocol: &tcp, Port: &namedPort},
				},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "web-1",
		DstPodNamespace: "prod", DstPodName: "db-1",
		DstIP:   "10.0.0.3",
		DstPort: 5432, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictAllow || got[0].Direction != DirectionEgress {
		t.Fatalf("expected Egress Allow via destination-pod named port, got %#v", got)
	}
}

func TestMatchCluster_NamespaceSelectorScopes(t *testing.T) {
	// Cluster-scoped policy with namespaceSelector matching team=platform.
	// Should apply to web pods in `monitoring` (team=platform) but not
	// in `dev` (team=app).
	lookup := newLookup()
	lookup.addPod("monitoring", "web-1", map[string]string{"app": "web"})
	lookup.addPod("dev", "web-1", map[string]string{"app": "web"})
	lookup.addPod("monitoring", "client-1", map[string]string{"app": "client"})
	lookup.addNamespace("monitoring", map[string]string{"team": "platform"})
	lookup.addNamespace("dev", map[string]string{"team": "app"})

	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "platform-web-deny"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			NamespaceSelector: ptrSelector(selectMatchLabels(map[string]string{"team": "platform"})),
			PodSelector:       selectMatchLabels(map[string]string{"app": "web"}),
			PolicyTypes:       []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			// no ingress rules — default-deny in the matched namespaces
		},
	}

	// Flow into monitoring's web pod → cluster policy applies → WouldDeny
	flow1 := Flow{
		SrcPodNamespace: "monitoring", SrcPodName: "client-1",
		DstPodNamespace: "monitoring", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := MatchCluster(flow1, cp, lookup)
	if got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny in matching ns, got %#v", got)
	}

	// Flow into dev's web pod → namespace doesn't match → NotApplicable
	flow2 := Flow{
		DstPodNamespace: "dev", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got = MatchCluster(flow2, cp, lookup)
	if got[0].Verdict != VerdictNotApplicable {
		t.Fatalf("expected NotApplicable in non-matching ns, got %#v", got)
	}
}

func TestMatchCluster_IngressRuleAllow(t *testing.T) {
	// Cluster policy with an ingress rule that explicitly allows from
	// pods carrying app=client. Flow from such a client pod → Allow.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPodAt("prod", "client-1", "10.0.0.2", map[string]string{"app": "client"})

	tcp := corev1.ProtocolTCP
	port := intstr.FromInt(8080)
	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web-allow-clients", UID: "uid-cp-allow"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{
					PodSelector: ptrSelector(selectMatchLabels(map[string]string{"app": "client"})),
				}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port}},
			}},
		},
	}

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		SrcIP:   "10.0.0.2",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := MatchCluster(flow, cp, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictAllow {
		t.Fatalf("expected Allow on ingress rule match, got %#v", got)
	}
	if got[0].PolicyUID != "uid-cp-allow" {
		t.Errorf("expected policyUID propagated, got %q", got[0].PolicyUID)
	}
}

func TestMatchCluster_IngressRuleNonMatchYieldsWouldDeny(t *testing.T) {
	// Same shape as above but the source pod's labels don't match the
	// rule's peer selector → no rule allows the flow → WouldDeny with a
	// reason that points at the failed match (not "no rules").
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("prod", "stranger", map[string]string{"app": "stranger"})

	tcp := corev1.ProtocolTCP
	port := intstr.FromInt(8080)
	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web-allow-clients-only"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress: []networkingv1.NetworkPolicyIngressRule{{
				From: []networkingv1.NetworkPolicyPeer{{
					PodSelector: ptrSelector(selectMatchLabels(map[string]string{"app": "client"})),
				}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port}},
			}},
		},
	}

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "stranger",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := MatchCluster(flow, cp, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny on non-matching peer, got %#v", got)
	}
	if got[0].Reason == "" {
		t.Error("expected a non-empty reason for the deny")
	}
	if got[0].Reason == "policy has no ingress rules — default-deny" {
		t.Errorf("expected the rule-mismatch reason, not the no-rules one: got %q", got[0].Reason)
	}
}

func TestMatchCluster_EgressRuleAllow(t *testing.T) {
	// Cluster-scoped egress: subject is the SOURCE pod, peer is the
	// destination. Allow when destination labels match.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPodAt("prod", "db-1", "10.0.0.3", map[string]string{"app": "db"})

	tcp := corev1.ProtocolTCP
	port := intstr.FromInt(5432)
	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web-egress-to-db"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress: []networkingv1.NetworkPolicyEgressRule{{
				To: []networkingv1.NetworkPolicyPeer{{
					PodSelector: ptrSelector(selectMatchLabels(map[string]string{"app": "db"})),
				}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &port}},
			}},
		},
	}

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "web-1",
		DstPodNamespace: "prod", DstPodName: "db-1",
		DstIP:   "10.0.0.3",
		DstPort: 5432, Protocol: ProtocolTCP,
	}
	got := MatchCluster(flow, cp, lookup)
	if len(got) != 1 {
		t.Fatalf("expected 1 result, got %d: %#v", len(got), got)
	}
	if got[0].Direction != DirectionEgress {
		t.Errorf("expected Egress direction, got %s", got[0].Direction)
	}
	if got[0].Verdict != VerdictAllow {
		t.Errorf("expected Allow on egress to allowed peer, got %s reason=%q", got[0].Verdict, got[0].Reason)
	}
}

func TestMatchCluster_EgressNoRulesDefaultDeny(t *testing.T) {
	// Cluster policy listing Egress in policyTypes but with empty
	// egress rules — every egress flow from the subject should be
	// WouldDeny with the "no egress rules" reason.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})

	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web-egress-deny-all"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "web-1",
		DstPodNamespace: "prod", DstPodName: "anywhere",
		DstPort: 80, Protocol: ProtocolTCP,
	}
	got := MatchCluster(flow, cp, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny on egress default-deny, got %#v", got)
	}
	if got[0].Reason != "policy has no egress rules — default-deny" {
		t.Errorf("expected egress-default-deny reason, got %q", got[0].Reason)
	}
}

func TestMatchCluster_NilSelectorMatchesAll(t *testing.T) {
	// nil namespaceSelector → applies to every namespace.
	lookup := newLookup()
	lookup.addPod("ns-a", "web-1", map[string]string{"app": "web"})
	lookup.addPod("ns-b", "web-1", map[string]string{"app": "web"})

	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "all-web-deny"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		},
	}

	for _, ns := range []string{"ns-a", "ns-b"} {
		flow := Flow{
			DstPodNamespace: ns, DstPodName: "web-1",
			DstPort: 8080, Protocol: ProtocolTCP,
		}
		got := MatchCluster(flow, cp, lookup)
		if got[0].Verdict != VerdictWouldDeny {
			t.Errorf("ns=%s: expected WouldDeny, got %s", ns, got[0].Verdict)
		}
	}
}

func TestMatchCluster_EmptyNamespaceSelectorMatchesUnlabelledNamespace(t *testing.T) {
	// Regression for the nil-vs-empty conflation: an
	// AuditClusterNetworkPolicy with namespaceSelector: {} (an EXPLICIT
	// empty selector — the "match all namespaces" idiom) must match a
	// known-but-unlabelled namespace. The Lookup contract is:
	//   nil → namespace UNKNOWN
	//   {}  → namespace exists with no labels
	// If the matcher reads {} as nil it short-circuits to NotApplicable
	// — silently breaking every cluster policy that uses the empty
	// selector against any default-created namespace.
	lookup := newLookup()
	lookup.addPod("default", "web-1", map[string]string{"app": "web"})
	// Explicitly seed an empty (not nil) labels map for "default".
	lookup.addNamespace("default", map[string]string{})

	emptySel := metav1.LabelSelector{} // {} — match everything
	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "match-all-deny"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			NamespaceSelector: &emptySel,
			PodSelector:       selectMatchLabels(map[string]string{"app": "web"}),
		},
	}
	flow := Flow{
		DstPodNamespace: "default", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := MatchCluster(flow, cp, lookup)
	if len(got) != 1 {
		t.Fatalf("expected 1 result, got %#v", got)
	}
	if got[0].Verdict != VerdictWouldDeny {
		t.Errorf("empty namespaceSelector + unlabelled namespace must match (WouldDeny here, no rules); got %s", got[0].Verdict)
	}
}

func TestMatchCluster_NilNamespaceLookupIsNotApplicable(t *testing.T) {
	// Counterpart to the empty-namespace test: when the namespace is
	// truly unknown to the cache (Lookup returns nil), the matcher
	// must NOT pretend it matches an empty namespaceSelector.
	// Returning NotApplicable is the safe default — the alternative
	// would be over-matching during informer warmup.
	lookup := newLookup()
	lookup.addPod("default", "web-1", map[string]string{"app": "web"})
	// NOTE: deliberately do NOT seed "default" in namespaces.

	emptySel := metav1.LabelSelector{}
	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "match-all-deny"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			NamespaceSelector: &emptySel,
			PodSelector:       selectMatchLabels(map[string]string{"app": "web"}),
		},
	}
	flow := Flow{
		DstPodNamespace: "default", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := MatchCluster(flow, cp, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictNotApplicable {
		t.Fatalf("unknown namespace must yield NotApplicable, got %#v", got)
	}
}

func TestEffectivePolicyTypes_DedupesInput(t *testing.T) {
	// CRD admission has list-type: set on policyTypes, but the matcher
	// shouldn't trust input it didn't validate itself — a cluster-admin
	// could apply a CRD without our list-type guard and let `[Ingress,
	// Ingress]` through. Without dedup the matcher would emit duplicate
	// Results and the status aggregator would double-count.
	cases := []struct {
		name string
		in   []networkingv1.PolicyType
		want []networkingv1.PolicyType
	}{
		{"empty stays empty", nil, nil},
		{"single value untouched", []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}},
		{"already-deduped passes through", []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}},
		{"duplicate ingress collapses", []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeIngress}, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}},
		{"duplicate egress collapses", []networkingv1.PolicyType{networkingv1.PolicyTypeEgress, networkingv1.PolicyTypeEgress}, []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}},
		{"order preserved across mixed dups", []networkingv1.PolicyType{networkingv1.PolicyTypeEgress, networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}, []networkingv1.PolicyType{networkingv1.PolicyTypeEgress, networkingv1.PolicyTypeIngress}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := dedupPolicyTypes(c.in)
			if len(got) != len(c.want) {
				t.Fatalf("len: want %d, got %d (%v)", len(c.want), len(got), got)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("idx %d: want %s, got %s", i, c.want[i], got[i])
				}
			}
		})
	}
}

func TestMatch_DuplicatePolicyTypesEmitOneResultPerDirection(t *testing.T) {
	// End-to-end pin for the dedup contract: feed a policy with
	// `policyTypes: [Ingress, Ingress]` and verify Match returns ONE
	// result for the matched flow (not two). Double-emission would
	// double the flowsEvaluated count in the status aggregator.
	lookup := newLookup()
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})

	p := policy("prod", "double-ingress", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{
			networkingv1.PolicyTypeIngress,
			networkingv1.PolicyTypeIngress, // dup
		},
	})
	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 80, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if len(got) != 1 {
		t.Fatalf("expected exactly 1 Result (no double-emit on duplicate policyTypes), got %d: %#v", len(got), got)
	}
	if got[0].Direction != DirectionIngress {
		t.Errorf("want Ingress, got %s", got[0].Direction)
	}
}

func TestMatch_NamedPortMismatchOnPort(t *testing.T) {
	// Container declares "http"=8080; flow hits 9090 — should not match.
	lookup := newLookup()
	dst := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-1", Labels: map[string]string{"app": "web"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "web", Ports: []corev1.ContainerPort{
					{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP},
				}},
			},
		},
	}
	lookup.pods["prod/web-1"] = dst
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	tcp := corev1.ProtocolTCP
	namedPort := intstr.FromString("http")
	p := policy("prod", "web-allow-named", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &namedPort}}},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 9090, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny when named port resolves to a different containerPort, got %#v", got)
	}
}

func TestMatch_NamedPortMismatchOnProtocol(t *testing.T) {
	// Upstream NetworkPolicy spec: a named-port match requires BOTH
	// the name AND the protocol to line up against the container's
	// ports[] declaration. Container declares "dns"=53/UDP; an
	// ingress rule asking for "dns"/TCP must not match — the rule
	// protocol is TCP, the container's named port is UDP.
	lookup := newLookup()
	dst := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "coredns-1", Labels: map[string]string{"app": "dns"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "coredns", Ports: []corev1.ContainerPort{
					{Name: "dns", ContainerPort: 53, Protocol: corev1.ProtocolUDP},
				}},
			},
		},
	}
	lookup.pods["prod/coredns-1"] = dst
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	tcp := corev1.ProtocolTCP
	namedPort := intstr.FromString("dns")
	p := policy("prod", "dns-allow-named", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "dns"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &namedPort}}},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "coredns-1",
		DstPort: 53, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny when named port resolves to a different protocol, got %#v", got)
	}
}

func TestMatch_NamedPortNotDeclaredOnPod(t *testing.T) {
	// Container declares only "https"; policy asks for "http". The
	// matcher loops through every container's ports[] looking for the
	// name; finding none, returns false. WouldDeny via the namedPort
	// fallthrough branch.
	lookup := newLookup()
	dst := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-1", Labels: map[string]string{"app": "web"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "web", Ports: []corev1.ContainerPort{
					{Name: "https", ContainerPort: 8443, Protocol: corev1.ProtocolTCP},
				}},
			},
		},
	}
	lookup.pods["prod/web-1"] = dst
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	tcp := corev1.ProtocolTCP
	namedPort := intstr.FromString("http")
	p := policy("prod", "web-allow-named", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &namedPort}}},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8443, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("expected WouldDeny when policy's named port isn't declared on any container, got %#v", got)
	}
}

func TestMatch_DenyWhenPeerPodUnknown(t *testing.T) {
	// Operational edge case: the peer pod was deleted between the
	// eBPF flow capture and the broker → evaluator forward. The
	// lookup returns nil for the peer namespace+name. The matcher
	// can't evaluate selectors against absent labels, so the rule
	// must NOT match — WouldDeny via the `peer == nil` short-circuit
	// in peerEntryMatches.
	//
	// This pins the documented limitation called out in
	// docs/concepts/audit-network-policy.mdx's "Limits + caveats":
	// a selector rule matches only a peer the Evaluator can confirm,
	// and a named pod that is gone is not one.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	// Deliberately do NOT add the peer pod — simulates the
	// delete-between-capture-and-eval race.

	p := policy("prod", "web-allow-frontend", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"tier": "frontend"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "deleted-client",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("unknown peer pod must produce WouldDeny, got %#v", got)
	}
}

func TestMatch_DenyOnCrossNamespacePeerWithoutNamespaceSelector(t *testing.T) {
	// Upstream NetworkPolicy semantics: a peer entry with NO
	// namespaceSelector restricts the peer to the policy's own
	// namespace (= the subject's namespace for namespaced
	// AuditNetworkPolicy). A peer pod in a DIFFERENT namespace —
	// even if its labels match the podSelector — must not match.
	//
	// Real-world hit: an operator forgets the namespaceSelector and
	// expects "any pod with this label, cluster-wide" to match. The
	// matcher correctly enforces the upstream same-namespace
	// constraint; this test pins that contract.
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	// Peer pod in OTHER namespace with the right labels.
	lookup.addPod("dev", "client-1", map[string]string{"tier": "frontend"})

	p := policy("prod", "web-allow-frontend", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					// No namespaceSelector — peer must share the
					// policy's namespace (prod). The dev/client-1 peer
					// must NOT match despite its labels.
					{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"tier": "frontend"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "dev", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("cross-namespace peer without namespaceSelector must produce WouldDeny, got %#v", got)
	}
}

func TestMatch_DenyWhenPeerNamespaceUnknown(t *testing.T) {
	// Edge case in peerEntryMatches's namespaceSelector branch: the
	// peer's namespace is unknown to the lookup (returns nil from
	// GetNamespaceLabels). The matcher returns false rather than
	// applying the selector against a nil map — the iter-99
	// distinction between "namespace known but unlabelled" (empty
	// map) and "namespace unknown" (nil).
	lookup := newLookup()
	lookup.addPod("prod", "web-1", map[string]string{"app": "web"})
	lookup.addPod("dev", "client-1", map[string]string{"tier": "frontend"})
	// Note: don't add `dev` namespace labels to lookup → GetNamespaceLabels
	// returns nil. peerEntryMatches treats that as "can't evaluate".

	tierSelector := selectMatchLabels(map[string]string{"env": "production"})
	p := policy("prod", "web-allow-frontend", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{
				From: []networkingv1.NetworkPolicyPeer{
					// namespaceSelector set → peer namespace must
					// match it. Without labels for the peer's ns, the
					// matcher conservatively returns false.
					{NamespaceSelector: &tierSelector,
						PodSelector: ptrSelector(selectMatchLabels(map[string]string{"tier": "frontend"}))},
				},
				Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
			},
		},
	})

	flow := Flow{
		SrcPodNamespace: "dev", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if len(got) != 1 || got[0].Verdict != VerdictWouldDeny {
		t.Fatalf("unknown peer namespace must produce WouldDeny, got %#v", got)
	}
}

func TestMatch_NamedPortContainerProtocolDefaultsTCP(t *testing.T) {
	// k8s containerPort.protocol is an optional field — when omitted,
	// the API server defaults it to TCP. The matcher must honor that
	// default rather than rejecting the empty string. Without this,
	// a container declaring just `name: http, port: 8080` (no explicit
	// protocol) would never match a NetworkPolicy named-port rule for
	// "http"/TCP. Pins the `cpProto == ""` → TCP branch in
	// namedPortMatches.
	lookup := newLookup()
	dst := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-1", Labels: map[string]string{"app": "web"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "web", Ports: []corev1.ContainerPort{
					// Protocol intentionally unset — should default to TCP.
					{Name: "http", ContainerPort: 8080},
				}},
			},
		},
	}
	lookup.pods["prod/web-1"] = dst
	lookup.addPod("prod", "client-1", map[string]string{"app": "client"})

	tcp := corev1.ProtocolTCP
	namedPort := intstr.FromString("http")
	p := policy("prod", "web-allow-named", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		Ingress: []networkingv1.NetworkPolicyIngressRule{
			{Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &namedPort}}},
		},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "client-1",
		DstPodNamespace: "prod", DstPodName: "web-1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	got := Match(flow, p, lookup)
	if got[0].Verdict != VerdictAllow {
		t.Fatalf("expected Allow when containerPort.protocol is unset (defaults to TCP), got %#v", got)
	}
}

// ipBlockMatches is IPv6-correct on its own (see TestIpBlockMatches_IPv6),
// but that only proves the innermost comparison. These tests drive a
// dual-stack flow — v6 on both SrcIP and DstIP — through Match, the
// package's entry point, so the whole chain is exercised: policyTypes
// resolution, subject-pod selection per direction, podSelector matching,
// rule iteration, peer routing via peerIP(), the ipBlock CIDR/except
// comparison, and port matching. A regression anywhere along that path
// (for example a future "normalise the IP" step that assumes dotted-quad)
// shows up here rather than silently degrading v6 clusters to
// allow-nothing.

// resultFor returns the Result for one direction. A two-directional
// policy emits one Result per direction; the direction not under test is
// NotApplicable because only one side of the flow is a known pod.
func resultFor(t *testing.T, results []Result, dir Direction) Result {
	t.Helper()
	for _, r := range results {
		if r.Direction == dir {
			return r
		}
	}
	t.Fatalf("no %s result in %#v", dir, results)
	return Result{}
}

// dualStackV6Policy allows a /64 of ULA space inbound on 8080 and a /32 of
// ULA service space outbound on 5432, each with an except subnet carved
// out. Both directions live in one policy so a single flow can be checked
// against both.
func dualStackV6Policy() *v1alpha1.AuditNetworkPolicy {
	return policy("prod", "web6-dualstack", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{
			networkingv1.PolicyTypeIngress,
			networkingv1.PolicyTypeEgress,
		},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From: []networkingv1.NetworkPolicyPeer{
				{IPBlock: &networkingv1.IPBlock{
					CIDR:   "fd00::/64",
					Except: []string{"fd00::bad:0/112"},
				}},
			},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
		}},
		Egress: []networkingv1.NetworkPolicyEgressRule{{
			To: []networkingv1.NetworkPolicyPeer{
				{IPBlock: &networkingv1.IPBlock{
					CIDR:   "fd00:96::/32",
					Except: []string{"fd00:96:dead::/48"},
				}},
			},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(5432)},
		}},
	})
}

func TestMatch_IPv6IPBlockIngress(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web6-1", map[string]string{"app": "web"})
	p := dualStackV6Policy()

	for _, tc := range []struct {
		name  string
		srcIP string
		port  int32
		want  Verdict
	}{
		{name: "peer inside cidr", srcIP: "fd00::7", port: 8080, want: VerdictAllow},
		{name: "peer at cidr lower bound", srcIP: "fd00::", port: 8080, want: VerdictAllow},
		{name: "peer at cidr upper bound", srcIP: "fd00::ffff:ffff:ffff:ffff", port: 8080, want: VerdictAllow},
		{name: "peer inside except subnet", srcIP: "fd00::bad:1", port: 8080, want: VerdictWouldDeny},
		{name: "peer just outside except subnet", srcIP: "fd00::bac:1", port: 8080, want: VerdictAllow},
		{name: "peer outside cidr", srcIP: "fd01::7", port: 8080, want: VerdictWouldDeny},
		// A /64 of IPv6 must not be reachable by an IPv4 peer just
		// because both sit in the same rule list.
		{name: "ipv4 peer against v6 block", srcIP: "10.0.0.7", port: 8080, want: VerdictWouldDeny},
		{name: "right peer wrong port", srcIP: "fd00::7", port: 9090, want: VerdictWouldDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Dual-stack flow: the subject pod's own address is v6 too.
			// Src is external (no pod identity), so the Egress direction
			// of this policy comes back NotApplicable.
			flow := Flow{
				DstPodNamespace: "prod", DstPodName: "web6-1",
				SrcIP: tc.srcIP, DstIP: "fd00::1",
				DstPort: tc.port, Protocol: ProtocolTCP,
			}
			results := Match(flow, p, lookup)
			got := resultFor(t, results, DirectionIngress)
			if got.Verdict != tc.want {
				t.Errorf("src=%s port=%d: verdict = %s, want %s (reason: %q)",
					tc.srcIP, tc.port, got.Verdict, tc.want, got.Reason)
			}
			if got.Verdict == VerdictWouldDeny && got.Reason == "" {
				t.Error("WouldDeny must carry a reason for the audit trail")
			}
		})
	}
}

func TestMatch_IPv6IPBlockEgress(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web6-1", map[string]string{"app": "web"})
	p := dualStackV6Policy()

	for _, tc := range []struct {
		name  string
		dstIP string
		port  int32
		want  Verdict
	}{
		{name: "peer inside cidr", dstIP: "fd00:96::a", port: 5432, want: VerdictAllow},
		{name: "peer inside except subnet", dstIP: "fd00:96:dead::1", port: 5432, want: VerdictWouldDeny},
		{name: "peer just outside except subnet", dstIP: "fd00:96:deae::1", port: 5432, want: VerdictAllow},
		{name: "peer outside cidr", dstIP: "fd00:97::a", port: 5432, want: VerdictWouldDeny},
		// The mixed-family case a real dual-stack pod hits: it also
		// talks to IPv4-only Services, and those flows are not covered
		// by a v6-only egress rule.
		{name: "ipv4 peer against v6 block", dstIP: "10.96.0.10", port: 5432, want: VerdictWouldDeny},
		{name: "right peer wrong port", dstIP: "fd00:96::a", port: 5433, want: VerdictWouldDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Dst is external (no pod identity), so the Ingress
			// direction of this policy comes back NotApplicable.
			flow := Flow{
				SrcPodNamespace: "prod", SrcPodName: "web6-1",
				SrcIP: "fd00::1", DstIP: tc.dstIP,
				DstPort: tc.port, Protocol: ProtocolTCP,
			}
			results := Match(flow, p, lookup)
			got := resultFor(t, results, DirectionEgress)
			if got.Verdict != tc.want {
				t.Errorf("dst=%s port=%d: verdict = %s, want %s (reason: %q)",
					tc.dstIP, tc.port, got.Verdict, tc.want, got.Reason)
			}
			if got.Verdict == VerdictWouldDeny && got.Reason == "" {
				t.Error("WouldDeny must carry a reason for the audit trail")
			}
		})
	}
}

// A pod-to-pod flow where both ends are v6 pods in the cluster: this
// drives both directions of the same policy off one Match call, so the
// per-direction subject selection is exercised with v6 addresses present
// on both sides rather than one side being external.
func TestMatch_IPv6FlowEvaluatesBothDirectionsInOneCall(t *testing.T) {
	lookup := newLookup()
	lookup.addPod("prod", "web6-1", map[string]string{"app": "web"})
	lookup.addPod("prod", "web6-2", map[string]string{"app": "web"})

	// Ingress allows the peer; egress does not list the peer's address,
	// so the same flow is allowed inbound and would-denied outbound.
	p := policy("prod", "web6-asymmetric", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{
			networkingv1.PolicyTypeIngress,
			networkingv1.PolicyTypeEgress,
		},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From: []networkingv1.NetworkPolicyPeer{
				{IPBlock: &networkingv1.IPBlock{CIDR: "fd00::/64"}},
			},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
		}},
		Egress: []networkingv1.NetworkPolicyEgressRule{{
			To: []networkingv1.NetworkPolicyPeer{
				{IPBlock: &networkingv1.IPBlock{CIDR: "fd00:96::/32"}},
			},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(5432)},
		}},
	})

	flow := Flow{
		SrcPodNamespace: "prod", SrcPodName: "web6-2",
		DstPodNamespace: "prod", DstPodName: "web6-1",
		SrcIP: "fd00::2", DstIP: "fd00::1",
		DstPort: 8080, Protocol: ProtocolTCP,
	}
	results := Match(flow, p, lookup)
	if len(results) != 2 {
		t.Fatalf("expected one result per direction, got %d: %#v", len(results), results)
	}
	if got := resultFor(t, results, DirectionIngress).Verdict; got != VerdictAllow {
		t.Errorf("ingress: verdict = %s, want %s", got, VerdictAllow)
	}
	// Egress peer is fd00::1, which is outside the fd00:96::/32 egress
	// block — and the port doesn't match either.
	if got := resultFor(t, results, DirectionEgress).Verdict; got != VerdictWouldDeny {
		t.Errorf("egress: verdict = %s, want %s", got, VerdictWouldDeny)
	}
}

// brokerFlow decodes a Flow from the JSON body the broker posts to
// /evaluate (broker/src/audit.rs, struct Flow), so the tests below read
// the peer identity through the field names the wire carries.
func brokerFlow(t *testing.T, body string) Flow {
	t.Helper()
	var flow Flow
	if err := json.Unmarshal([]byte(body), &flow); err != nil {
		t.Fatalf("decode broker flow %s: %v", body, err)
	}
	return flow
}

// Addresses of the pods the tests below share.
const (
	webIP    = "10.0.0.1"
	clientIP = "10.0.0.2"
	cartIP   = "10.1.0.3"
)

// peerLookup holds web-1 and client-1 in prod and cart-1 in shop, each at
// its own address.
func peerLookup() *fakeLookup {
	lookup := newLookup()
	lookup.addNamespace("prod", map[string]string{"env": "prod"})
	lookup.addNamespace("shop", map[string]string{"team": "shop"})
	lookup.addPodAt("prod", "web-1", webIP, map[string]string{"app": "web"})
	lookup.addPodAt("prod", "client-1", clientIP, map[string]string{"app": "client"})
	lookup.addPodAt("shop", "cart-1", cartIP, map[string]string{"app": "cart"})
	return lookup
}

// ingressAtWeb is an INGRESS row captured at web-1 as a broker that names
// no peer sends it: the row's own pod and the two addresses.
func ingressAtWeb(srcIP string) string {
	return `"dstPodNamespace":"prod","dstPodName":"web-1","srcIP":"` + srcIP +
		`","dstIP":"` + webIP + `","dstPort":8080,"protocol":"TCP","timestamp":"2026-11-07T10:00:00+00:00"`
}

// egressAtClient is the EGRESS counterpart, captured at client-1.
func egressAtClient(dstIP string) string {
	return `"srcPodNamespace":"prod","srcPodName":"client-1","srcIP":"` + clientIP +
		`","dstIP":"` + dstIP + `","dstPort":8080,"protocol":"TCP","timestamp":"2026-11-07T10:00:00+00:00"`
}

// webAllowsClients selects web and admits app=client pods of its own
// namespace on 8080.
func webAllowsClients() *v1alpha1.AuditNetworkPolicy {
	return policy("prod", "web-allow-clients", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From: []networkingv1.NetworkPolicyPeer{
				{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"app": "client"}))},
			},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
		}},
	})
}

// clientReachesWeb selects client and lets it out to app=web pods on 8080.
func clientReachesWeb() *v1alpha1.AuditNetworkPolicy {
	return policy("prod", "client-egress", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "client"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		Egress: []networkingv1.NetworkPolicyEgressRule{{
			To: []networkingv1.NetworkPolicyPeer{
				{PodSelector: ptrSelector(selectMatchLabels(map[string]string{"app": "web"}))},
			},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
		}},
	})
}

// The matcher learns which pod the peer is from the namespace and name on
// the Flow: it does no lookup by IP. A selector rule therefore matches
// pod-to-pod traffic only when the broker names the peer.
// kguardian-dev/kguardian#2072 is a broker sending the subject pod and
// both addresses but never the peer, which makes every podSelector and
// namespaceSelector rule a WouldDeny.
func TestMatch_SelectorPeerMatchesOnlyWithThePeerIdentity(t *testing.T) {
	lookup := peerLookup()

	cases := []struct {
		name string
		spec networkingv1.NetworkPolicySpec
		dir  Direction
		// row is the flow without the peer's identity, peer the fields
		// that name it.
		row    string
		peer   string
		reason string
	}{
		{
			name:   "ingress podSelector",
			spec:   webAllowsClients().Spec,
			dir:    DirectionIngress,
			row:    ingressAtWeb(clientIP),
			peer:   `"srcPodNamespace":"prod","srcPodName":"client-1"`,
			reason: "no ingress rule matched both peer and port",
		},
		{
			name: "ingress namespaceSelector and podSelector",
			spec: networkingv1.NetworkPolicySpec{
				PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				Ingress: []networkingv1.NetworkPolicyIngressRule{{
					From: []networkingv1.NetworkPolicyPeer{{
						NamespaceSelector: ptrSelector(selectMatchLabels(map[string]string{"team": "shop"})),
						PodSelector:       ptrSelector(selectMatchLabels(map[string]string{"app": "cart"})),
					}},
					Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
				}},
			},
			dir:    DirectionIngress,
			row:    ingressAtWeb(cartIP),
			peer:   `"srcPodNamespace":"shop","srcPodName":"cart-1"`,
			reason: "no ingress rule matched both peer and port",
		},
		{
			name:   "egress podSelector",
			spec:   clientReachesWeb().Spec,
			dir:    DirectionEgress,
			row:    egressAtClient(webIP),
			peer:   `"dstPodNamespace":"prod","dstPodName":"web-1"`,
			reason: "no egress rule matched both peer and port",
		},
		{
			name: "egress namespaceSelector",
			spec: networkingv1.NetworkPolicySpec{
				PodSelector: selectMatchLabels(map[string]string{"app": "client"}),
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
				Egress: []networkingv1.NetworkPolicyEgressRule{{
					To: []networkingv1.NetworkPolicyPeer{
						{NamespaceSelector: ptrSelector(selectMatchLabels(map[string]string{"team": "shop"}))},
					},
					Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
				}},
			},
			dir:    DirectionEgress,
			row:    egressAtClient(cartIP),
			peer:   `"dstPodNamespace":"shop","dstPodName":"cart-1"`,
			reason: "no egress rule matched both peer and port",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := policy("prod", "selector-rule", tc.spec)

			anonymous := resultFor(t, Match(brokerFlow(t, "{"+tc.row+"}"), p, lookup), tc.dir)
			if anonymous.Verdict != VerdictWouldDeny || anonymous.Reason != tc.reason {
				t.Errorf("without the peer identity: got %s (%q), want %s (%q)",
					anonymous.Verdict, anonymous.Reason, VerdictWouldDeny, tc.reason)
			}

			named := resultFor(t, Match(brokerFlow(t, "{"+tc.row+","+tc.peer+"}"), p, lookup), tc.dir)
			if named.Verdict != VerdictAllow {
				t.Errorf("with the peer identity: got %s (%q), want %s",
					named.Verdict, named.Reason, VerdictAllow)
			}
		})
	}
}

// Cluster-scoped policies go through the same peer matching, so they need
// the peer identity for the same reason.
func TestMatchCluster_SelectorPeerMatchesOnlyWithThePeerIdentity(t *testing.T) {
	lookup := peerLookup()

	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "web-allow-clients"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			NamespaceSelector: ptrSelector(selectMatchLabels(map[string]string{"env": "prod"})),
			PodSelector:       selectMatchLabels(map[string]string{"app": "web"}),
			PolicyTypes:       []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
			Ingress:           webAllowsClients().Spec.Ingress,
		},
	}

	row := ingressAtWeb(clientIP)
	anonymous := MatchCluster(brokerFlow(t, "{"+row+"}"), cp, lookup)
	if len(anonymous) != 1 || anonymous[0].Verdict != VerdictWouldDeny {
		t.Errorf("without the peer identity: want one WouldDeny, got %#v", anonymous)
	}
	named := MatchCluster(brokerFlow(t, "{"+row+`,"srcPodNamespace":"prod","srcPodName":"client-1"}`), cp, lookup)
	if len(named) != 1 || named[0].Verdict != VerdictAllow {
		t.Errorf("with the peer identity: want one Allow, got %#v", named)
	}
}

// An ipBlock rule matches on the peer address alone. That is how a peer
// the broker cannot name as a pod is still matched: a Service ClusterIP, a
// host-network pod (its address is the node's) or an external address.
func TestMatch_IPBlockPeerMatchesWithOrWithoutThePeerIdentity(t *testing.T) {
	lookup := peerLookup()

	p := policy("prod", "web-allow-pod-cidr", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "web"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From:  []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24"}}},
			Ports: []networkingv1.NetworkPolicyPort{tcpPort(8080)},
		}},
	})

	row := ingressAtWeb(clientIP)
	for name, body := range map[string]string{
		"without the peer identity": "{" + row + "}",
		"with the peer identity":    "{" + row + `,"srcPodNamespace":"prod","srcPodName":"client-1"}`,
	} {
		got := Match(brokerFlow(t, body), p, lookup)
		if len(got) != 1 || got[0].Verdict != VerdictAllow {
			t.Errorf("%s: want one Allow via ipBlock, got %#v", name, got)
		}
	}
}

// A name is the broker's attribution of an address, made at ingest; the
// labels a selector is matched on are the ones the pod with that name has
// now. They describe the same peer only if that pod holds the address the
// flow carries, so a named peer that does not is unknown, and the rule
// does not match. Trusting the name alone fails as an Allow, which is the
// wrong direction for a tool that is consulted before enforcing.
func TestMatch_NamedPeerMustHoldTheFlowAddress(t *testing.T) {
	lookup := peerLookup()
	// Dual-stack, the IPv6 address only in podIPs.
	lookup.pods["prod/client-6"] = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod", Name: "client-6",
			Labels: map[string]string{"app": "client"},
		},
		Status: corev1.PodStatus{
			PodIP:  "10.0.0.6",
			PodIPs: []corev1.PodIP{{IP: "10.0.0.6"}, {IP: "fd00::6"}},
		},
	}
	// A host-network pod carrying the label the rule admits. Its address
	// is its node's.
	lookup.pods["prod/client-host"] = &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod", Name: "client-host",
			Labels: map[string]string{"app": "client"},
		},
		Spec:   corev1.PodSpec{HostNetwork: true},
		Status: corev1.PodStatus{PodIP: "192.168.1.10", PodIPs: []corev1.PodIP{{IP: "192.168.1.10"}}},
	}

	const wouldDeny, allow = VerdictWouldDeny, VerdictAllow
	cases := []struct {
		name string
		p    *v1alpha1.AuditNetworkPolicy
		dir  Direction
		flow Flow
		want Verdict
	}{
		{
			name: "ingress: the named pod holds the source address",
			p:    webAllowsClients(), dir: DirectionIngress,
			flow: brokerFlow(t, "{"+ingressAtWeb(clientIP)+`,"srcPodNamespace":"prod","srcPodName":"client-1"}`),
			want: allow,
		},
		{
			// The address moved to another pod while the previous
			// holder's name still resolves, or the row is simply wrong.
			name: "ingress: the source address is not the named pod's",
			p:    webAllowsClients(), dir: DirectionIngress,
			flow: brokerFlow(t, "{"+ingressAtWeb(cartIP)+`,"srcPodNamespace":"prod","srcPodName":"client-1"}`),
			want: wouldDeny,
		},
		{
			name: "ingress: no source address to check the name against",
			p:    webAllowsClients(), dir: DirectionIngress,
			flow: Flow{
				SrcPodNamespace: "prod", SrcPodName: "client-1",
				DstPodNamespace: "prod", DstPodName: "web-1",
				DstPort: 8080, Protocol: ProtocolTCP,
			},
			want: wouldDeny,
		},
		{
			name: "ingress: the address is one of the pod's, in the other family",
			p:    webAllowsClients(), dir: DirectionIngress,
			flow: brokerFlow(t, "{"+ingressAtWeb("fd00::6")+`,"srcPodNamespace":"prod","srcPodName":"client-6"}`),
			want: allow,
		},
		{
			name: "ingress: an IPv6 address is compared as an address, not as text",
			p:    webAllowsClients(), dir: DirectionIngress,
			flow: brokerFlow(t, "{"+ingressAtWeb("FD00:0:0:0:0:0:0:6")+`,"srcPodNamespace":"prod","srcPodName":"client-6"}`),
			want: allow,
		},
		{
			// The broker does not name a host-network pod it knows to be
			// one, but it learns that from the pod's manifest and a
			// controller may post none.
			name: "ingress: a named host-network pod is not a selector peer",
			p:    webAllowsClients(), dir: DirectionIngress,
			flow: brokerFlow(t, "{"+ingressAtWeb("192.168.1.10")+`,"srcPodNamespace":"prod","srcPodName":"client-host"}`),
			want: wouldDeny,
		},
		{
			name: "egress: the named pod holds the destination address",
			p:    clientReachesWeb(), dir: DirectionEgress,
			flow: brokerFlow(t, "{"+egressAtClient(webIP)+`,"dstPodNamespace":"prod","dstPodName":"web-1"}`),
			want: allow,
		},
		{
			name: "egress: the destination address is not the named pod's",
			p:    clientReachesWeb(), dir: DirectionEgress,
			flow: brokerFlow(t, "{"+egressAtClient(cartIP)+`,"dstPodNamespace":"prod","dstPodName":"web-1"}`),
			want: wouldDeny,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resultFor(t, Match(tc.flow, tc.p, lookup), tc.dir)
			if got.Verdict != tc.want {
				t.Errorf("got %s (%q), want %s", got.Verdict, got.Reason, tc.want)
			}
		})
	}
}

// A pod that has run to completion still lists its address in status,
// for as long as the pod object exists, after the CNI has given that
// address to another pod. Named as the peer it would pass the address
// check, and its labels would decide the verdict for whoever holds the
// address now. A terminating pod is different: it is still running and
// the address is still its own.
func TestMatch_NamedPeerThatHasFinishedIsUnknown(t *testing.T) {
	deleted := metav1.Now()
	cases := []struct {
		name        string
		phase       corev1.PodPhase
		terminating bool
		want        Verdict
	}{
		{name: "running", phase: corev1.PodRunning, want: VerdictAllow},
		{name: "succeeded", phase: corev1.PodSucceeded, want: VerdictWouldDeny},
		{name: "failed", phase: corev1.PodFailed, want: VerdictWouldDeny},
		{name: "terminating", phase: corev1.PodRunning, terminating: true, want: VerdictAllow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The peer on each side in turn: client-1 as the source of
			// web's ingress rule, web-1 as the destination of the
			// client's egress rule.
			for _, side := range []struct {
				peer string
				p    *v1alpha1.AuditNetworkPolicy
				dir  Direction
				body string
			}{
				{
					peer: "prod/client-1", p: webAllowsClients(), dir: DirectionIngress,
					body: "{" + ingressAtWeb(clientIP) + `,"srcPodNamespace":"prod","srcPodName":"client-1"}`,
				},
				{
					peer: "prod/web-1", p: clientReachesWeb(), dir: DirectionEgress,
					body: "{" + egressAtClient(webIP) + `,"dstPodNamespace":"prod","dstPodName":"web-1"}`,
				},
			} {
				lookup := peerLookup()
				pod := lookup.pods[side.peer]
				pod.Status.Phase = tc.phase
				if tc.terminating {
					pod.DeletionTimestamp = &deleted
				}
				got := resultFor(t, Match(brokerFlow(t, side.body), side.p, lookup), side.dir)
				if got.Verdict != tc.want {
					t.Errorf("%s peer %s: got %s (%q), want %s",
						side.dir, side.peer, got.Verdict, got.Reason, tc.want)
				}
			}
		})
	}
}

// A named port is resolved on the destination pod. On egress that pod is
// the peer, so it has to be the pod the flow really went to: a name whose
// pod does not hold the destination address resolves nothing, even under
// a rule that admits every peer.
func TestMatch_EgressNamedPortNeedsAVerifiedDestination(t *testing.T) {
	lookup := peerLookup()
	lookup.pods["prod/web-1"].Spec.Containers = []corev1.Container{{
		Name:  "web",
		Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}},
	}}

	tcp := corev1.ProtocolTCP
	named := intstr.FromString("http")
	p := policy("prod", "client-egress-http", networkingv1.NetworkPolicySpec{
		PodSelector: selectMatchLabels(map[string]string{"app": "client"}),
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		Egress: []networkingv1.NetworkPolicyEgressRule{{
			// No `to:`: any peer, but only on the port named http.
			Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &named}},
		}},
	})

	const dst = `,"dstPodNamespace":"prod","dstPodName":"web-1"}`
	held := Match(brokerFlow(t, "{"+egressAtClient(webIP)+dst), p, lookup)
	if got := resultFor(t, held, DirectionEgress).Verdict; got != VerdictAllow {
		t.Errorf("destination holds the address: got %s, want %s", got, VerdictAllow)
	}
	elsewhere := Match(brokerFlow(t, "{"+egressAtClient(cartIP)+dst), p, lookup)
	if got := resultFor(t, elsewhere, DirectionEgress).Verdict; got != VerdictWouldDeny {
		t.Errorf("destination address is another pod's: got %s, want %s", got, VerdictWouldDeny)
	}
}

// Until a broker that names peers is deployed, every body carries the
// row's own pod and the two addresses and nothing else. None of the peer
// checks, and no observedDirection, can change what such a body gets:
// each expectation here is also what the matcher answered before them.
func TestMatch_BodiesFromABrokerThatNamesNoPeerAreEvaluatedAsBefore(t *testing.T) {
	lookup := peerLookup()
	lookup.pods["prod/web-1"].Spec.Containers = []corev1.Container{{
		Name:  "web",
		Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}},
	}}
	tcp := corev1.ProtocolTCP
	http := intstr.FromString("http")
	namedHTTP := []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &http}}
	podCIDR := []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "10.0.0.0/24"}}}
	web := selectMatchLabels(map[string]string{"app": "web"})
	client := selectMatchLabels(map[string]string{"app": "client"})
	ingress := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	egress := []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}

	cases := []struct {
		name string
		spec networkingv1.NetworkPolicySpec
		body string
		dir  Direction
		want Verdict
	}{
		{
			name: "ingress selector rule",
			spec: webAllowsClients().Spec,
			body: ingressAtWeb(clientIP), dir: DirectionIngress, want: VerdictWouldDeny,
		},
		{
			name: "ingress ipBlock rule",
			spec: networkingv1.NetworkPolicySpec{
				PodSelector: web, PolicyTypes: ingress,
				Ingress: []networkingv1.NetworkPolicyIngressRule{{From: podCIDR}},
			},
			body: ingressAtWeb(clientIP), dir: DirectionIngress, want: VerdictAllow,
		},
		{
			name: "ingress rule open to any peer, on the subject's named port",
			spec: networkingv1.NetworkPolicySpec{
				PodSelector: web, PolicyTypes: ingress,
				Ingress: []networkingv1.NetworkPolicyIngressRule{{Ports: namedHTTP}},
			},
			body: ingressAtWeb(clientIP), dir: DirectionIngress, want: VerdictAllow,
		},
		{
			name: "ingress with no rules",
			spec: networkingv1.NetworkPolicySpec{PodSelector: web, PolicyTypes: ingress},
			body: ingressAtWeb(clientIP), dir: DirectionIngress, want: VerdictWouldDeny,
		},
		{
			name: "egress selector rule",
			spec: clientReachesWeb().Spec,
			body: egressAtClient(webIP), dir: DirectionEgress, want: VerdictWouldDeny,
		},
		{
			name: "egress ipBlock rule",
			spec: networkingv1.NetworkPolicySpec{
				PodSelector: client, PolicyTypes: egress,
				Egress: []networkingv1.NetworkPolicyEgressRule{{To: podCIDR}},
			},
			body: egressAtClient(webIP), dir: DirectionEgress, want: VerdictAllow,
		},
		{
			// The destination was never named, so its ports were never
			// known.
			name: "egress rule open to any peer, on a named port",
			spec: networkingv1.NetworkPolicySpec{
				PodSelector: client, PolicyTypes: egress,
				Egress: []networkingv1.NetworkPolicyEgressRule{{Ports: namedHTTP}},
			},
			body: egressAtClient(webIP), dir: DirectionEgress, want: VerdictWouldDeny,
		},
		{
			// An INGRESS row has no source pod, so it has no egress
			// subject, and the reverse.
			name: "ingress row against an egress policy",
			spec: clientReachesWeb().Spec,
			body: ingressAtWeb(clientIP), dir: DirectionEgress, want: VerdictNotApplicable,
		},
		{
			name: "egress row against an ingress policy",
			spec: webAllowsClients().Spec,
			body: egressAtClient(webIP), dir: DirectionIngress, want: VerdictNotApplicable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flow := brokerFlow(t, "{"+tc.body+"}")
			namespaced := resultFor(t, Match(flow, policy("prod", "p", tc.spec), lookup), tc.dir)
			if namespaced.Verdict != tc.want {
				t.Errorf("namespaced: got %s (%q), want %s", namespaced.Verdict, namespaced.Reason, tc.want)
			}
			cp := &v1alpha1.AuditClusterNetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "p"},
				Spec: v1alpha1.ClusterNetworkPolicySpec{
					PodSelector: tc.spec.PodSelector,
					PolicyTypes: tc.spec.PolicyTypes,
					Ingress:     tc.spec.Ingress,
					Egress:      tc.spec.Egress,
				},
			}
			cluster := resultFor(t, MatchCluster(flow, cp, lookup), tc.dir)
			if cluster.Verdict != tc.want {
				t.Errorf("cluster: got %s (%q), want %s", cluster.Verdict, cluster.Reason, tc.want)
			}
		})
	}
}

// The broker stores one row per capture point, so a pod-to-pod connection
// is evaluated twice, once from each end. With both pods named, either
// row makes both pods subjects. observedDirection says which end the row
// was captured at, and only that direction is evaluated.
func TestMatch_ObservedDirectionLimitsEvaluationToTheCapturedSide(t *testing.T) {
	lookup := peerLookup()
	// One policy, both directions, selecting both pods: web-1 is its
	// ingress subject and client-1 its egress subject for the same flow.
	// Ingress admits clients; egress admits nothing.
	p := policy("prod", "both-directions", networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{},
		PolicyTypes: []networkingv1.PolicyType{
			networkingv1.PolicyTypeIngress,
			networkingv1.PolicyTypeEgress,
		},
		Ingress: webAllowsClients().Spec.Ingress,
	})
	cp := &v1alpha1.AuditClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "both-directions"},
		Spec: v1alpha1.ClusterNetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: p.Spec.PolicyTypes,
			Ingress:     p.Spec.Ingress,
		},
	}
	both := ingressAtWeb(clientIP) + `,"srcPodNamespace":"prod","srcPodName":"client-1"`

	cases := []struct {
		name            string
		body            string
		ingress, egress Verdict
	}{
		{
			// A broker that predates the field: both pods are subjects,
			// exactly as before it existed.
			name:    "absent",
			body:    "{" + both + "}",
			ingress: VerdictAllow, egress: VerdictWouldDeny,
		},
		{
			name:    "Ingress",
			body:    "{" + both + `,"observedDirection":"Ingress"}`,
			ingress: VerdictAllow, egress: VerdictNotApplicable,
		},
		{
			name:    "Egress",
			body:    "{" + both + `,"observedDirection":"Egress"}`,
			ingress: VerdictNotApplicable, egress: VerdictWouldDeny,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flow := brokerFlow(t, tc.body)
			for kind, results := range map[string][]Result{
				"namespaced": Match(flow, p, lookup),
				"cluster":    MatchCluster(flow, cp, lookup),
			} {
				if len(results) != 2 {
					t.Fatalf("%s: want one result per direction, got %#v", kind, results)
				}
				if got := resultFor(t, results, DirectionIngress).Verdict; got != tc.ingress {
					t.Errorf("%s ingress: got %s, want %s", kind, got, tc.ingress)
				}
				if got := resultFor(t, results, DirectionEgress).Verdict; got != tc.egress {
					t.Errorf("%s egress: got %s, want %s", kind, got, tc.egress)
				}
			}
		})
	}
}
