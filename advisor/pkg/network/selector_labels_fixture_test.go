package network

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// Selector labels (issue #1494), CLI side. Every case in the shared
// selector_labels.json is generated through PolicyService, the path
// `kubectl kguardian gen networkpolicy` takes, per policy kind: with the case
// pod as the policy's target, and as an ingress peer of a fixed target. The
// selector and the comment lines must be the fixture's; llm-bridge and the
// frontend run the same cases. Pods are decoded from the broker's wire shape,
// as the CLI receives them.

type selectorLabelsCase struct {
	Name           string            `json:"name"`
	Kind           string            `json:"kind"`
	Pod            json.RawMessage   `json:"pod"`
	Selector       map[string]string `json:"selector"`
	TargetComments []string          `json:"target_comments"`
	// PeerSelector is nil for a peer that is not selected by labels.
	PeerSelector map[string]string `json:"peer_selector"`
	PeerComments []string          `json:"peer_comments"`
}

// fallback reports whether the case's selector is the pod's own labels, the
// path that must emit exactly what it emitted before the stored selector was
// honoured.
func (c selectorLabelsCase) fallback() bool { return c.Kind != "workload_selector" }

type selectorLabelsFixture struct {
	TargetScenario struct {
		EgressIP   string `json:"egress_ip"`
		EgressPort string `json:"egress_port"`
		TimeStamp  string `json:"time_stamp"`
	} `json:"target_scenario"`
	PeerScenario struct {
		IngressPort    string          `json:"ingress_port"`
		TimeStamp      string          `json:"time_stamp"`
		StoredRowIP    string          `json:"stored_row_ip"`
		StoredCases    []string        `json:"stored_cases"`
		Target         json.RawMessage `json:"target"`
		TargetComments []string        `json:"target_comments"`
	} `json:"peer_scenario"`
	Cases []selectorLabelsCase `json:"cases"`
}

func loadSelectorLabelsFixture(t *testing.T) selectorLabelsFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "fixtures", "generators", "networkpolicy", "selector_labels.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var f selectorLabelsFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return f
}

func fixturePod(t *testing.T, raw json.RawMessage) *api.PodDetail {
	t.Helper()
	var d api.PodDetail
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("decode pod: %v", err)
	}
	return &d
}

// selectorLabelsKinds is both policy kinds, with the label-source prefix each
// one puts on a selector key.
var selectorLabelsKinds = map[PolicyType]string{StandardPolicy: "", CiliumPolicy: "k8s:"}

// cliPolicy generates a policy for target the way the CLI does and returns
// it parsed, with its comment lines in order.
func cliPolicy(t *testing.T, kind PolicyType, target *api.PodDetail, traffic []api.PodTraffic, others ...*api.PodDetail) (map[string]interface{}, []string) {
	t.Helper()
	stub := stubBrokerData{traffic: traffic, pods: map[string]*api.PodDetail{target.PodIP: target}, allPods: []api.PodDetail{*target}}
	for _, o := range others {
		stub.pods[o.PodIP] = o
		stub.allPods = append(stub.allPods, *o)
	}
	svc := NewPolicyService(&mockConfigProvider{}, StandardPolicy)
	svc.UseBrokerData(stub)
	svc.RegisterGenerator(NewStandardPolicyGenerator())
	svc.RegisterGenerator(NewCiliumPolicyGenerator())
	out, err := svc.GeneratePolicy(target.Name, kind)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	var parsed map[string]interface{}
	if err := yaml.Unmarshal(out.YAML, &parsed); err != nil {
		t.Fatalf("parse output: %v\n%s", err, out.YAML)
	}
	lines := []string{}
	for _, l := range strings.Split(string(out.YAML), "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	return parsed, lines
}

// dig walks nested maps and slices by key / index; nil when a step is missing.
func dig(v interface{}, path ...interface{}) interface{} {
	for _, step := range path {
		switch s := step.(type) {
		case string:
			m, ok := v.(map[string]interface{})
			if !ok {
				return nil
			}
			v = m[s]
		case int:
			l, ok := v.([]interface{})
			if !ok || s >= len(l) {
				return nil
			}
			v = l[s]
		}
	}
	return v
}

// labelMap reads a matchLabels value; an absent one is no labels.
func labelMap(v interface{}) map[string]string {
	out := map[string]string{}
	m, _ := v.(map[string]interface{})
	for k, val := range m {
		out[k], _ = val.(string)
	}
	return out
}

func prefixed(labels map[string]string, prefix string) map[string]string {
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[prefix+k] = v
	}
	return out
}

func targetSelector(policy map[string]interface{}, kind PolicyType) map[string]string {
	if kind == CiliumPolicy {
		return labelMap(dig(policy, "spec", "endpointSelector", "matchLabels"))
	}
	return labelMap(dig(policy, "spec", "podSelector", "matchLabels"))
}

// peerSelector is the selector of the first ingress rule's peer, or nil when
// the peer is not selected by labels (an ipBlock / CIDR).
func peerSelector(policy map[string]interface{}, kind PolicyType) map[string]string {
	var labels interface{}
	if kind == CiliumPolicy {
		labels = dig(policy, "spec", "ingress", 0, "fromEndpoints", 0, "matchLabels")
	} else {
		labels = dig(policy, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels")
	}
	if labels == nil {
		return nil
	}
	return labelMap(labels)
}

// targetTraffic is the two ways a target is generated: with one egress row
// to an external address, and with self-traffic only, which leaves no rule
// and takes the deny-all path.
func targetTraffic(f selectorLabelsFixture, pod *api.PodDetail) map[string][]api.PodTraffic {
	return map[string][]api.PodTraffic{
		"with traffic": {{
			TrafficType: "EGRESS", SrcIP: pod.PodIP, DstIP: f.TargetScenario.EgressIP, DstPort: f.TargetScenario.EgressPort,
			Protocol: corev1.ProtocolTCP, TimeStamp: f.TargetScenario.TimeStamp,
		}},
		"deny all": {{TrafficType: "EGRESS", SrcIP: pod.PodIP, DstIP: pod.PodIP, DstPort: "80", Protocol: corev1.ProtocolTCP}},
	}
}

func TestSelectorLabelsFixture_Target(t *testing.T) {
	f := loadSelectorLabelsFixture(t)
	for _, c := range f.Cases {
		pod := fixturePod(t, c.Pod)
		for kind, prefix := range selectorLabelsKinds {
			for name, traffic := range targetTraffic(f, pod) {
				t.Run(c.Name+"/"+string(kind)+"/"+name, func(t *testing.T) {
					policy, comments := cliPolicy(t, kind, pod, traffic)
					if got, want := targetSelector(policy, kind), prefixed(c.Selector, prefix); !reflect.DeepEqual(got, want) {
						t.Errorf("target selector = %v, want %v", got, want)
					}
					if !reflect.DeepEqual(comments, c.TargetComments) {
						t.Errorf("comments = %q, want %q", comments, c.TargetComments)
					}
					// The name is still derived from the pod name: renaming
					// would orphan policies already applied.
					suffix := "-" + string(kind) + "-policy"
					if name == "deny all" {
						suffix += "-deny-all"
					}
					if got := dig(policy, "metadata", "name"); got != pod.Name+suffix {
						t.Errorf("policy name = %v, want %s", got, pod.Name+suffix)
					}
				})
			}
		}
	}
}

func TestSelectorLabelsFixture_Peer(t *testing.T) {
	f := loadSelectorLabelsFixture(t)
	target := fixturePod(t, f.PeerScenario.Target)
	stored := map[string]bool{}
	for _, name := range f.PeerScenario.StoredCases {
		stored[name] = true
	}
	for _, c := range f.Cases {
		peer := fixturePod(t, c.Pod)
		row := api.PodTraffic{
			TrafficType: "INGRESS", SrcIP: target.PodIP, SrcPodPort: f.PeerScenario.IngressPort, DstIP: peer.PodIP, DstPort: "40000",
			Protocol: corev1.ProtocolTCP, TimeStamp: f.PeerScenario.TimeStamp,
		}
		rows := map[string]api.PodTraffic{"by IP": row}
		if stored[c.Name] {
			// The identity the broker stored on the row at ingest, from an
			// address no pod record holds: only the stored identity resolves.
			row.DstIP = f.PeerScenario.StoredRowIP
			row.PeerKind, row.PeerNamespace, row.PeerName = "pod", peer.Namespace, peer.Name
			rows["stored identity"] = row
		}
		for kind, prefix := range selectorLabelsKinds {
			for name, row := range rows {
				t.Run(c.Name+"/"+string(kind)+"/"+name, func(t *testing.T) {
					policy, comments := cliPolicy(t, kind, target, []api.PodTraffic{row}, peer)
					var want map[string]string
					if c.PeerSelector != nil {
						want = prefixed(c.PeerSelector, prefix)
					}
					if got := peerSelector(policy, kind); !reflect.DeepEqual(got, want) {
						t.Errorf("peer selector = %v, want %v", got, want)
					}
					if want := append(append([]string{}, f.PeerScenario.TargetComments...), c.PeerComments...); !reflect.DeepEqual(comments, want) {
						t.Errorf("comments = %q, want %q", comments, want)
					}
				})
			}
		}
	}
}

// Wherever the selector is built from the pod's own labels it is exactly
// those labels: nothing is taken out, nothing is added, so the selector
// matches no more pods than it did before the stored selector was honoured.
// This test passes against the generators as they were on main, which is the
// proof that the fallback output is unchanged.
func TestSelectorLabelsFixture_FallbackSelectorIsThePodsOwnLabels(t *testing.T) {
	f := loadSelectorLabelsFixture(t)
	target := fixturePod(t, f.PeerScenario.Target)
	for _, c := range f.Cases {
		if !c.fallback() {
			continue
		}
		pod := fixturePod(t, c.Pod)
		own := pod.Pod.Labels
		if own == nil {
			own = map[string]string{}
		}
		for kind, prefix := range selectorLabelsKinds {
			t.Run(c.Name+"/"+string(kind), func(t *testing.T) {
				for name, traffic := range targetTraffic(f, pod) {
					policy, _ := cliPolicy(t, kind, pod, traffic)
					if got, want := targetSelector(policy, kind), prefixed(own, prefix); !reflect.DeepEqual(got, want) {
						t.Errorf("%s: target selector = %v, want the pod's own labels %v", name, got, want)
					}
				}
				policy, _ := cliPolicy(t, kind, target, []api.PodTraffic{{
					TrafficType: "INGRESS", SrcIP: target.PodIP, SrcPodPort: f.PeerScenario.IngressPort, DstIP: pod.PodIP, DstPort: "40000",
					Protocol: corev1.ProtocolTCP, TimeStamp: f.PeerScenario.TimeStamp,
				}}, pod)
				// A peer with no labels is pinned by its IP, never selected.
				var want map[string]string
				if len(own) > 0 {
					want = prefixed(own, prefix)
				}
				if got := peerSelector(policy, kind); !reflect.DeepEqual(got, want) {
					t.Errorf("peer selector = %v, want the pod's own labels %v", got, want)
				}
			})
		}
	}
}
