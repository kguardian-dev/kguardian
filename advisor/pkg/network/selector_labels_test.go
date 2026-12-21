package network

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func selectorPod(labels, stored map[string]string) *api.PodDetail {
	return &api.PodDetail{
		Name: "web-abc-1", Namespace: "prod", WorkloadSelectorLabels: stored,
		Pod: corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: labels}},
	}
}

func TestRevisionLabelKeys_MatchSharedFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "test", "fixtures", "generators", "networkpolicy", "selector_labels.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fixture struct {
		Keys []string `json:"revision_label_keys"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	got := make([]string, 0, len(revisionLabelKeys))
	for k := range revisionLabelKeys {
		got = append(got, k)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, fixture.Keys) {
		t.Errorf("revisionLabelKeys = %v, want the fixture's %v", got, fixture.Keys)
	}
}

func TestSelectorFor(t *testing.T) {
	labels := map[string]string{"app": "web", "tier": "edge", "pod-template-hash": "abc"}

	t.Run("a usable stored selector is used as it is", func(t *testing.T) {
		stored := map[string]string{"app": "web"}
		got := selectorFor(selectorPod(labels, stored))
		if !got.FromWorkload || !reflect.DeepEqual(got.Labels, stored) || got.RevisionKeys != nil {
			t.Errorf("got %+v", got)
		}
	})

	// Every fallback returns the pod's label map itself: nothing is taken
	// out of it and nothing is added.
	fallbacks := map[string]map[string]string{
		"no stored selector":                           nil,
		"an empty stored selector":                     {},
		"a stored selector that names a revision key":  {"app": "web", "pod-template-hash": "abc"},
		"a stored selector that is only revision keys": {"controller-uid": "u-1"},
		// It does not select this pod, whatever the record says.
		"a stored selector with a value the pod does not carry": {"app": "web-debug"},
		"a stored selector with a key the pod does not carry":   {"app": "web", "track": "stable"},
	}
	for name, stored := range fallbacks {
		t.Run(name, func(t *testing.T) {
			got := selectorFor(selectorPod(labels, stored))
			if got.FromWorkload {
				t.Fatalf("stored selector %v must not be used", stored)
			}
			if reflect.ValueOf(got.Labels).Pointer() != reflect.ValueOf(labels).Pointer() {
				t.Errorf("Labels is not the pod's own label map: %v", got.Labels)
			}
			if want := []string{"pod-template-hash"}; !reflect.DeepEqual(got.RevisionKeys, want) {
				t.Errorf("RevisionKeys = %v, want %v", got.RevisionKeys, want)
			}
		})
	}

	t.Run("a pod with no labels has none, with or without a stored selector to check", func(t *testing.T) {
		for _, stored := range []map[string]string{nil, {"app": "web"}} {
			got := selectorFor(selectorPod(nil, stored))
			if got.FromWorkload || len(got.Labels) != 0 || got.RevisionKeys != nil {
				t.Errorf("stored %v: got %+v", stored, got)
			}
		}
	})

	t.Run("revision keys are reported sorted", func(t *testing.T) {
		got := selectorFor(selectorPod(map[string]string{"job-name": "j", "controller-uid": "u", "app": "x"}, nil))
		if want := []string{"controller-uid", "job-name"}; !reflect.DeepEqual(got.RevisionKeys, want) {
			t.Errorf("RevisionKeys = %v, want %v", got.RevisionKeys, want)
		}
	})
}

func TestTargetSelectorComments_NameTheWorkloadWhenKnown(t *testing.T) {
	pod := selectorPod(map[string]string{"app": "web"}, map[string]string{"app": "web"})
	sel := selectorFor(pod)
	for want, set := range map[string]func(){
		"selector of its workload, so":                func() { pod.WorkloadKind, pod.WorkloadName = "", "" },
		"selector of its workload web, so":            func() { pod.WorkloadKind, pod.WorkloadName = "", "web" },
		"selector of its workload Deployment/web, so": func() { pod.WorkloadKind, pod.WorkloadName = "Deployment", "web" },
	} {
		set()
		lines := targetSelectorComments(pod, sel)
		if len(lines) != 3 || !strings.Contains(lines[0], want) || !strings.HasPrefix(lines[0], "prod/web-abc-1 is selected by") {
			t.Errorf("want %q in %q", want, lines)
		}
		// What it applies to is the labels, not a workload's membership.
		if !strings.HasSuffix(lines[0], "so this policy applies to every pod carrying those labels.") {
			t.Errorf("got %q", lines[0])
		}
	}
}

func TestPeerSelectorComment_OnlyForAPodsOwnLabels(t *testing.T) {
	stored := selectorPod(map[string]string{"app": "web", "pod-template-hash": "abc"}, map[string]string{"app": "web"})
	if got := peerSelectorComment(stored, selectorFor(stored)); got != "" {
		t.Errorf("a peer selected by its workload's selector needs no comment, got %q", got)
	}
	// Labels known to change make it a WARNING: the rule stops matching and
	// observed traffic is denied.
	own := selectorPod(map[string]string{"app": "web", "pod-template-hash": "abc"}, nil)
	if got, want := peerSelectorComment(own, selectorFor(own)), "WARNING: peer prod/web-abc-1 has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: pod-template-hash; the rule then stops matching and this traffic is denied"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// Otherwise it is a plain note.
	plain := selectorPod(map[string]string{"cnpg.io/instanceRole": "primary"}, nil)
	if got, want := peerSelectorComment(plain, selectorFor(plain)), "peer prod/web-abc-1 has no usable workload selector and is selected by all of its own labels; the rule stops matching when any of them changes"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A generator built on its own says nothing about its selectors: that is the
// output the goldens shared with the broker pin. PolicyService turns the
// notes on for everything the CLI writes.
func TestSelectorNotes_OffUntilPolicyServiceRegistersTheGenerator(t *testing.T) {
	pod := selectorPod(map[string]string{"app": "web", "pod-template-hash": "abc"}, nil)
	pod.PodIP = "10.0.0.1"
	for _, gen := range []CommentedPolicyGenerator{NewStandardPolicyGenerator(), NewCiliumPolicyGenerator()} {
		_, comments, err := gen.GenerateWithComments(pod.Name, nil, pod)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if !comments.IsEmpty() {
			t.Errorf("%s: a bare generator emitted %v", gen.GetType(), comments.Header)
		}
		NewPolicyService(&mockConfigProvider{}, StandardPolicy).RegisterGenerator(gen)
		_, comments, err = gen.GenerateWithComments(pod.Name, nil, pod)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		if len(comments.Header) != 3 || !strings.HasPrefix(comments.Header[0], "WARNING: prod/web-abc-1 has no usable workload selector") {
			t.Errorf("%s: registered generator emitted %v", gen.GetType(), comments.Header)
		}
	}
}
