package network

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kguardian-dev/kguardian/advisor/pkg/api"
)

// Selector labels for a policy's target and for a peer that resolves to a pod.
//
// A selector is only as stable as the labels in it. The broker record carries
// the owning workload's selector (workload_selector_labels) for Deployment,
// StatefulSet and DaemonSet pods: it is the same across rollouts, and it is
// used whenever it is usable. A policy built on it applies to every pod
// carrying those labels although its rules come from one pod's traffic, and
// the header says so.
//
// Any other pod (a Job or CronJob run, an Argo Rollouts pod, a pod owned by
// an operator's own kind, or one whose owner lookup failed) is selected by
// its own labels, exactly as before. No label is taken out: what is left can
// be shared with other workloads, and a selector that matches more pods than
// the one observed is worse than one that stops matching. Such a selector
// does stop matching when one of its labels changes, which pod-template-hash
// does on every rollout (issue #1494), so the policy says so: a WARNING
// block in the header for the target, a line above the rule for a peer. The
// peer's line is a WARNING when its labels include a known per-revision key:
// when that label changes, traffic that was observed is denied.
//
// The notes are opt-in (setSelectorNotes). PolicyService, the CLI's
// generation path, turns them on. A generator built on its own emits none,
// which is the output the goldens shared with the broker pin. The choice of
// labels and the wording are shared with llm-bridge and the frontend;
// test/fixtures/generators/networkpolicy/selector_labels.json pins all three.

// revisionLabelKeys are the label keys known to name one pod, run or revision
// rather than a workload: the broker's INSTANCE_LABELS (profile_export.rs),
// the Argo Rollouts hash and the Job labels. The list decides what a WARNING
// names and whether a stored selector is trusted. It never changes which
// labels a selector is built from.
var revisionLabelKeys = map[string]struct{}{
	"pod-template-hash":                        {},
	"rollouts-pod-template-hash":               {},
	"controller-revision-hash":                 {},
	"pod-template-generation":                  {},
	"statefulset.kubernetes.io/pod-name":       {},
	"apps.kubernetes.io/pod-index":             {},
	"controller-uid":                           {},
	"batch.kubernetes.io/controller-uid":       {},
	"job-name":                                 {},
	"batch.kubernetes.io/job-name":             {},
	"batch.kubernetes.io/job-completion-index": {},
}

// revisionKeysIn returns the known per-revision keys among labels, sorted.
func revisionKeysIn(labels map[string]string) []string {
	var keys []string
	for k := range labels {
		if _, ok := revisionLabelKeys[k]; ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// podSelector is the label set a selector for one pod is built from.
type podSelector struct {
	Labels map[string]string
	// FromWorkload: Labels is the stored workload selector. Otherwise it is
	// the pod's own labels, untouched (possibly none).
	FromWorkload bool
	// RevisionKeys are the known per-revision keys among the pod's own
	// labels, sorted. Empty with FromWorkload.
	RevisionKeys []string
}

// selectorFor picks the labels a selector for d is built from. A stored
// workload selector is usable when it is non-empty, names no per-revision key
// and is carried by the pod itself, key for key and value for value. A
// ReplicaSet's own selector carries pod-template-hash, and one that reached
// the record would be no more stable than the pod's labels. A selector the
// pod's own labels do not contain does not select the pod, whatever the
// record says: the labels changed after it was stored, or the record holds
// no labels to check it against.
func selectorFor(d *api.PodDetail) podSelector {
	if stored := d.WorkloadSelectorLabels; len(stored) > 0 && len(revisionKeysIn(stored)) == 0 && labelsContain(d.Pod.Labels, stored) {
		return podSelector{Labels: stored, FromWorkload: true}
	}
	return podSelector{Labels: d.Pod.Labels, RevisionKeys: revisionKeysIn(d.Pod.Labels)}
}

// workloadRef names a pod's workload for a note: " Deployment/web", " web"
// when the kind is unknown, "" when the broker knows neither.
func workloadRef(d *api.PodDetail) string {
	switch {
	case d.WorkloadKind != "" && d.WorkloadName != "":
		return " " + d.WorkloadKind + "/" + d.WorkloadName
	case d.WorkloadName != "":
		return " " + d.WorkloadName
	}
	return ""
}

// targetSelectorComments is the header block saying what the target's
// selector is. Line breaks are fixed so every generator emits the same lines.
func targetSelectorComments(d *api.PodDetail, sel podSelector) []string {
	who := d.Namespace + "/" + d.Name
	switch {
	case sel.FromWorkload:
		return []string{
			fmt.Sprintf("%s is selected by the selector of its workload%s, so this policy applies to every pod carrying those labels.", who, workloadRef(d)),
			"Its rules come from the traffic observed on this one pod. Generate and apply the other pods' policies with it:",
			"traffic that only another of those pods makes is denied until that pod's policy allows it.",
		}
	case len(sel.Labels) == 0:
		return []string{
			fmt.Sprintf("WARNING: %s has no labels and no usable workload selector, so the selector below is empty.", who),
			"An empty selector selects every pod in the namespace: applied as it is, this policy restricts all of them.",
			"Label the pod template and generate again.",
		}
	case len(sel.RevisionKeys) > 0:
		return []string{
			fmt.Sprintf("WARNING: %s has no usable workload selector, so this policy selects it by all of its own labels", who),
			fmt.Sprintf("and stops matching when any of them changes. These change with every rollout, run or pod: %s.", strings.Join(sel.RevisionKeys, ", ")),
			"Edit the selector down to labels that are stable and select only this workload before applying.",
		}
	}
	return []string{
		fmt.Sprintf("WARNING: %s has no usable workload selector, so this policy selects it by all of its own labels", who),
		"and stops matching when any of them changes (a version, chart or role label, for example).",
		"Edit the selector down to labels that are stable and select only this workload before applying.",
	}
}

// peerSelectorComment is the line above a rule whose pod peer is selected by
// its own labels; "" for a peer selected by its workload's selector. It is a
// WARNING when those labels include a known per-revision key: the rule then
// stops matching at the peer's next rollout or run, and traffic that was
// observed is denied.
func peerSelectorComment(d *api.PodDetail, sel podSelector) string {
	if sel.FromWorkload {
		return ""
	}
	who := "peer " + d.Namespace + "/" + d.Name
	if len(sel.RevisionKeys) > 0 {
		return fmt.Sprintf("WARNING: %s has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: %s; the rule then stops matching and this traffic is denied",
			who, strings.Join(sel.RevisionKeys, ", "))
	}
	return who + " has no usable workload selector and is selected by all of its own labels; the rule stops matching when any of them changes"
}

// selectorNotesAware is implemented by generators that can say how their
// selectors were chosen, so PolicyService can turn the notes on.
type selectorNotesAware interface {
	setSelectorNotes(bool)
}
