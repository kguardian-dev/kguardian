// Selector labels shared by the standard (networkPolicyGenerator) and Cilium
// (ciliumPolicyGenerator) policy builders, for the policy's target and for a
// peer that resolves to a pod.
//
// A selector is only as stable as the labels in it. The Broker record carries
// the owning workload's selector (`workload_selector_labels`) for Deployment,
// StatefulSet and DaemonSet pods: it is the same across rollouts and is used
// whenever it is usable. A policy built on it applies to every pod carrying
// those labels, and the header says so and names the pods whose traffic the
// rules were built from.
//
// Any other pod (a Job or CronJob run, an Argo Rollouts pod, a pod owned by
// an operator's own kind, one whose owner lookup failed) is selected by its
// own labels, exactly as before. No label is taken out: what is left can be
// shared with other workloads, and a selector that matches more pods than the
// one observed is worse than one that stops matching. Such a selector does
// stop matching when one of its labels changes, as `pod-template-hash` does
// on every rollout (issue #1494), so the policy says so: a leading WARNING
// block for the target, a line above the rule for a peer. The peer's line is
// a WARNING when its labels include a known per-revision key: when that label
// changes, traffic that was observed is denied.
//
// The notes are opt-in (`PolicyNoteOptions`). The editor asks for them; a bare
// generator call emits none, which is the output the goldens shared with the
// Broker pin. The choice of labels and the peer lines must stay byte-identical
// to llm-bridge and the advisor, and so must a target's WARNING for a single
// pod: test/fixtures/generators/networkpolicy/selector_labels.json pins all
// three. What differs here is what a policy's rules are built from. The CLI
// and the assistant read one pod's traffic. A node in the UI is every live
// pod that shares an identity, and its traffic is theirs merged
// (hooks/usePodData), so the target block says how many pods and which.

import type { PodInfo, PodNodeData } from '../types';

/** Ask a generator to say what each selector is built from. */
export interface PolicyNoteOptions {
  selectorNotes?: boolean;
}

/** Label keys known to name one pod, run or revision rather than a workload:
 *  the Broker's INSTANCE_LABELS (profile_export.rs), the Argo Rollouts hash
 *  and the Job labels. The list decides what a WARNING names and whether a
 *  stored selector is trusted. It never changes which labels a selector is
 *  built from. */
export const REVISION_LABEL_KEYS: ReadonlySet<string> = new Set([
  'pod-template-hash',
  'rollouts-pod-template-hash',
  'controller-revision-hash',
  'pod-template-generation',
  'statefulset.kubernetes.io/pod-name',
  'apps.kubernetes.io/pod-index',
  'controller-uid',
  'batch.kubernetes.io/controller-uid',
  'job-name',
  'batch.kubernetes.io/job-name',
  'batch.kubernetes.io/job-completion-index',
]);

const bytewise = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The known per-revision keys among `labels`, sorted. */
export function revisionKeysIn(labels: Record<string, string>): string[] {
  return Object.keys(labels).filter((k) => REVISION_LABEL_KEYS.has(k)).sort(bytewise);
}

/**
 * A stored workload selector that can be used as a selector for a pod with
 * these labels, or null: a non-empty JSON object whose values are all
 * strings, that names no per-revision key, and that the pod's own labels
 * contain, key for key and value for value. The column is free-form JSON on
 * the Broker: an array used to render as `"0": app`, and a number value threw
 * in the YAML writer. It is used whole or not at all, since dropping the
 * entries that do not parse would leave one that matches more pods. A
 * ReplicaSet's own selector carries `pod-template-hash`, and one that reached
 * the record would be no more stable than the pod's labels. A selector the
 * pod's labels do not contain does not select the pod, whatever the record
 * says: the labels changed after it was stored, or the record holds no labels
 * to check it against.
 */
export function usableWorkloadSelector(v: unknown, podLabels: Record<string, string> | null | undefined): Record<string, string> | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const entries = Object.entries(v);
  if (entries.length === 0) return null;
  if (entries.some(([k, val]) => typeof val !== 'string' || REVISION_LABEL_KEYS.has(k) || podLabels?.[k] !== val)) return null;
  return v as Record<string, string>;
}

export interface SelectorChoice {
  /** null when the record has neither a usable stored selector nor labels. */
  labels: Record<string, string> | null;
  /** `workload`: the stored selector. `pod`: the pod's own labels, untouched. */
  source: 'workload' | 'pod' | 'none';
}

/** The labels a selector for this pod is built from: see the file comment. */
export function podSelector(pod: Pick<PodInfo, 'workload_selector_labels' | 'pod_obj'>): SelectorChoice {
  const labels = pod.pod_obj?.metadata?.labels;
  const stored = usableWorkloadSelector(pod.workload_selector_labels, labels);
  if (stored) return { labels: stored, source: 'workload' };
  if (labels && Object.keys(labels).length > 0) return { labels, source: 'pod' };
  return { labels: null, source: 'none' };
}

/** " Deployment/web", " web" when the kind is unknown, "" when neither is. */
const workloadRef = (pod: Pick<PodInfo, 'workload_kind' | 'workload_name'>): string =>
  pod.workload_kind && pod.workload_name ? ` ${pod.workload_kind}/${pod.workload_name}` : pod.workload_name ? ` ${pod.workload_name}` : '';

/** How many pod names a note spells out before it counts the rest. */
const NAMED_PODS = 3;

/** "1 live pod: a", "3 live pods: a, b, c", "5 live pods: a, b, c and 2 more". */
function observedPods(pods: readonly Pick<PodInfo, 'pod_name'>[]): string {
  const names = pods.slice(0, NAMED_PODS).map((p) => p.pod_name).join(', ');
  const rest = pods.length - NAMED_PODS;
  return `${pods.length} live pod${pods.length === 1 ? '' : 's'}: ${names}${rest > 0 ? ` and ${rest} more` : ''}`;
}

/**
 * The leading comment block saying what the target's selector is and what
 * its rules were built from. Line breaks are fixed, not re-flowed.
 *
 * `node.pod` is the pod the selector is taken from, `node.pods` every live
 * pod of the node, whose merged traffic the rules come from. For a node of
 * one pod the WARNING lines are the ones the advisor and llm-bridge emit. The
 * note for a stored selector is this generator's own: theirs says the rules
 * come from one pod and that the other pods' policies are to be generated
 * with it, which is not what happens here. A target with no labels at all is
 * this generator's own case too: it guesses `app: <pod name>` where the other
 * two emit an empty selector.
 */
export function targetSelectorComments(node: Pick<PodNodeData, 'pod' | 'pods'>, sel: SelectorChoice): string[] {
  const pod = node.pod;
  const observed = node.pods?.length ? node.pods : [pod];
  const who = `${pod.pod_namespace || 'default'}/${pod.pod_name}`;
  if (sel.source === 'workload') {
    const workload = workloadRef(pod);
    return [
      `This policy selects by ${workload ? `the selector of workload${workload}` : 'a stored workload selector'} and applies to every pod carrying those labels.`,
      `Its rules come from the traffic observed on ${observedPods(observed)}.`,
      'A pod that carries those labels and was not observed is restricted to the same rules.',
    ];
  }
  // The selector is one pod's labels (or a guess from its name); say so when
  // the rules are not that pod's alone.
  const merged = observed.length > 1 ? [`Its rules come from the traffic observed on ${observedPods(observed)}, not on this pod alone.`] : [];
  if (sel.labels === null) {
    return [
      `WARNING: ${who} has no labels and no usable workload selector, so the selector below is a guess`,
      `(app: ${pod.pod_name}) that most likely matches no pod. Label the pod template and generate again.`,
      ...merged,
    ];
  }
  const keys = revisionKeysIn(sel.labels);
  return [
    `WARNING: ${who} has no usable workload selector, so this policy selects it by all of its own labels`,
    keys.length > 0
      ? `and stops matching when any of them changes. These change with every rollout, run or pod: ${keys.join(', ')}.`
      : 'and stops matching when any of them changes (a version, chart or role label, for example).',
    'Edit the selector down to labels that are stable and select only this workload before applying.',
    ...merged,
  ];
}

/**
 * The `# ...` line above a rule whose pod peer is selected by its own labels
 * (`labels`), or by the `app: <pod name>` guess when it has none (`null`). A
 * WARNING when the rule is known to stop matching: the labels include a
 * per-revision key, or the selector is the guess. Traffic that was observed
 * is then denied.
 */
export function peerSelectorComment(namespace: string, podName: string, labels: Record<string, string> | null): string {
  const who = `peer ${namespace}/${podName}`;
  if (labels === null) {
    return `WARNING: ${who} has no labels and no usable workload selector; app: ${podName} is a guess that most likely matches no pod, so this traffic is denied`;
  }
  const keys = revisionKeysIn(labels);
  return keys.length > 0
    ? `WARNING: ${who} has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: ${keys.join(', ')}; the rule then stops matching and this traffic is denied`
    : `${who} has no usable workload selector and is selected by all of its own labels; the rule stops matching when any of them changes`;
}

/** A comment line that warns, as opposed to one that only explains. */
export const isWarningLine = (line: string): boolean => line.startsWith('WARNING:');

/**
 * The lines the editor raises as an alert: the policy's leading block when it
 * warns, and every WARNING above a rule (a peer selected by labels known to
 * change), each once, in document order. Empty when nothing warns.
 */
export function policyAlertLines(leading: readonly string[] | undefined, rules: readonly { comments?: string[] }[]): string[] {
  const head = leading?.some(isWarningLine) ? [...leading] : [];
  const above = rules.flatMap((r) => r.comments ?? []).filter(isWarningLine);
  return Array.from(new Set([...head, ...above]));
}
