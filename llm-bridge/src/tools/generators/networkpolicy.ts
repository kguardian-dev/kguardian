import { Document, isNode, visit } from "yaml";
import { log } from "../../logger.js";

// In-process NetworkPolicy / CiliumNetworkPolicy generation. A faithful
// TypeScript port of the advisor's Go generators (pkg/network standard_policy.go,
// cilium_policy.go, types.go) so the assistant produces the same policy the
// advisor did — letting the advisor Deployment be retired. Parity is proven
// against the shared G2 netpol goldens (compared as parsed objects, since YAML
// serialization differs harmlessly between the Go and TS emitters).
//
// Peer identity is resolved through an injected resolver (broker /svc/ip,
// /pod/ip) — the same seam the advisor uses (BrokerData) and the frontend uses
// (resolveTrafficIdentity).

export interface PeerIdentity {
  // Service selector (priority 1) or a pod's selector labels (priority 2: its
  // workload's stored selector, else its own labels); null → external CIDR.
  selector?: Record<string, string>;
  namespace?: string;
  // Pod peers selected by their own labels only, and only from a resolver
  // made with selectorNotes: the line rendered above the rule.
  selectorNote?: string;
  // Host-network pod (broker host_network === true). Takes precedence over
  // selector: its labels select nothing the CNI can see, so the peer is
  // rendered as the observed node IP (NetworkPolicy ipBlock) or the host
  // entities (Cilium) with an explanatory comment. false/undefined ⇒ normal.
  hostNetwork?: boolean;
  // Identity for the comment: workload_name (falls back to podName) and
  // node_name (falls back to the observed IP). For a Service whose backing
  // pods are host-network, `service` is the Service name (rendered as
  // "<ns>/svc/<name>") and `node` the sorted, deduped node list of those pods.
  podName?: string;
  workload?: string;
  node?: string;
  service?: string;
  // Service case only: distinct backend pod IPs (= node IPs), sorted bytewise.
  // NetworkPolicy is evaluated post-DNAT, so these — never the ClusterIP —
  // are the ipBlock peers. Cilium ignores them (entities cover every node).
  backendIPs?: string[];
  // Service case only: the named container ports of those backends, which
  // resolve a named targetPort to a number (an ipBlock / host entity has no
  // endpoints to resolve a name against).
  backendPorts?: BrokerContainerPort[];
  // Unattributed: pods held this IP but none can be proven to have been the
  // peer at flow time (all started later), or the row's stored identity no
  // longer exists. Rendered as an ipBlock / CIDR with a comment — never a
  // selector for whoever holds the IP today.
  unattributed?: boolean;
  // Set when the peer is a Service (selector or host-network backed): its
  // name and spec.ports, so an egress port observed on the ClusterIP (the
  // Service port, pre-DNAT) is mapped to the backend targetPort the policy
  // must allow. `ports` empty/absent = unknown: the port is kept and the rule
  // commented. Absent = not a Service; ports are used as observed.
  svcPorts?: { name: string; namespace: string; ports?: BrokerServicePort[] | null };
}

/** One broker service_spec.spec.ports[] entry (Kubernetes ServicePort). */
export interface BrokerServicePort {
  name?: string;
  port?: unknown;
  protocol?: unknown;
  targetPort?: unknown;
}

// The broker pod record (/pod/info listing, /pod/ip) fields the generators
// read. started_at / pod_ips / time_stamp / metadata.uid are broker-api-v4;
// an older broker simply omits them.
export interface BrokerPodListEntry {
  pod_name?: string; pod_namespace?: string; pod_ip?: string; host_network?: boolean | null;
  node_name?: string; workload_name?: string; is_dead?: boolean;
  workload_kind?: string | null;
  // The owning workload's spec.selector.matchLabels, stored by the controller
  // for Deployment / StatefulSet / DaemonSet owners; null for any other pod.
  // Free-form JSON on the broker, hence unknown (see usableWorkloadSelector).
  workload_selector_labels?: unknown;
  pod_ips?: string[] | null; time_stamp?: string | null; started_at?: string | null;
  pod_obj?: { metadata?: { uid?: string; labels?: Record<string, string> }; spec?: { nodeName?: string; containers?: { ports?: BrokerContainerPort[] | null }[] | null } };
}

/** One pod_obj.spec.containers[].ports[] entry. */
export interface BrokerContainerPort { name?: string; containerPort?: unknown; protocol?: unknown }

function labelsContain(labels: Record<string, string> | undefined, selector: Record<string, string>): boolean {
  return Object.entries(selector).every(([k, v]) => labels?.[k] === v);
}

/**
 * Host-network identity for a Service, or null when none of its alive,
 * selector-matching backing pods (same namespace) is host_network === true.
 * Mirrors advisor hostNetworkServiceBackends/hostNetworkServiceComment: the
 * node is the sorted, deduplicated node list (node_name, then
 * pod_obj.spec.nodeName) of the host-network backends; empty ⇒ the generator
 * falls back to the observed IP.
 */
export function hostNetworkServiceIdentity(
  svc: { svc_name?: string; svc_namespace?: string; selector: Record<string, string> },
  pods: BrokerPodListEntry[],
): PeerIdentity | null {
  if (!svc.svc_name || Object.keys(svc.selector).length === 0) return null;
  const backends = pods.filter((p) =>
    p && !p.is_dead && p.pod_namespace === svc.svc_namespace && p.host_network === true
    && labelsContain(p.pod_obj?.metadata?.labels, svc.selector));
  if (backends.length === 0) return null;
  const nodes = [...new Set(backends.map((p) => p.node_name || p.pod_obj?.spec?.nodeName || "").filter(Boolean))].sort();
  const backendIPs = [...new Set(backends.map((p) => p.pod_ip || "").filter(Boolean))].sort();
  const backendPorts = backends.flatMap((p) => (p.pod_obj?.spec?.containers ?? []).flatMap((c) => c?.ports ?? []));
  return { hostNetwork: true, namespace: svc.svc_namespace, service: svc.svc_name, selector: svc.selector, node: nodes.join(","), backendIPs, backendPorts };
}

// The identity the broker stamped on a traffic row at ingest (broker-api-v4).
export interface StoredPeer {
  kind: string; // pod | node | service
  namespace: string;
  name: string;
  uid: string;
  workloadKind: string;
  workloadName: string;
}

// Row context handed to the resolver beside the IP: the stored identity (null
// when the broker left the row unresolved) and the row's time_stamp for the
// start-time guard.
export interface PeerRowContext {
  peer: StoredPeer | null;
  timeStamp: string;
}

// resolvePeer(ip, row) → identity, or null for an unresolvable/external IP.
// Resolvers that ignore `row` behave exactly as before v4 (no stored identity,
// no guard).
export type PeerResolver = (ip: string, row: PeerRowContext) => Promise<PeerIdentity | null>;

export interface TrafficRow {
  traffic_type?: string;   // INGRESS | EGRESS
  pod_port?: string;       // our pod's port (ingress)
  traffic_in_out_ip?: string;   // peer IP
  traffic_in_out_port?: string; // peer port (egress)
  ip_protocol?: string;    // TCP | UDP
  // First-observed time, broker naive UTC ("2026-07-23T10:00:00[.ffffff]").
  time_stamp?: string | null;
  // Peer identity resolved by the broker at ingest (broker-api-v4). null /
  // absent on legacy rows and on flows whose peer never resolved.
  peer_kind?: string | null;
  peer_namespace?: string | null;
  peer_name?: string | null;
  peer_uid?: string | null;
  peer_workload_kind?: string | null;
  peer_workload_name?: string | null;
  peer_resolved_at?: string | null;
}

/** The ingest-time identity of a row, or null when the broker left it unresolved. */
export function storedPeerOf(row: TrafficRow): StoredPeer | null {
  if (!row.peer_kind) return null;
  return {
    kind: row.peer_kind, namespace: row.peer_namespace ?? "", name: row.peer_name ?? "", uid: row.peer_uid ?? "",
    workloadKind: row.peer_workload_kind ?? "", workloadName: row.peer_workload_name ?? "",
  };
}

export interface PodInfo {
  name: string;
  namespace: string;
  ip: string;
  labels: Record<string, string>;
  // broker workload_selector_labels for the TARGET pod. When usable it is the
  // policy's selector and `labels` is not used (see targetSelector).
  workloadSelectorLabels?: unknown;
  // broker workload_kind, beside `workload`: names the workload in the note.
  workloadKind?: string | null;
  // broker host_network for the TARGET pod: true ⇒ the policy is headed by a
  // WARNING (no selector can select a host-network pod). null/undefined/false
  // ⇒ unchanged output.
  hostNetwork?: boolean | null;
  workload?: string;
}

// YAML comments emitted beside a policy. The policy object cannot carry them,
// so generators return them separately and policyToYAML splices them in.
// Lines are stored without the leading "# ". Rule comments are keyed by the
// index of the emitted rule in spec.ingress / spec.egress.
export interface PolicyComments {
  header: string[];
  ingress: Record<number, string[]>;
  egress: Record<number, string[]>;
}

export interface GeneratedPolicy {
  policy: Record<string, unknown>;
  comments: PolicyComments;
}

const newComments = (): PolicyComments => ({ header: [], ingress: {}, egress: {} });

function addRuleComment(bucket: Record<number, string[]>, idx: number, line: string): void {
  if (!line) return;
  (bucket[idx] ??= []).push(line);
}

export function hasComments(c: PolicyComments | undefined): boolean {
  return !!c && (c.header.length > 0 || Object.keys(c.ingress).length > 0 || Object.keys(c.egress).length > 0);
}

// ---- Host-network peers and targets ------------------------------------------
//
// Mirrors advisor pkg/network/hostnetwork.go: identical wording, identical
// fallbacks, because the goldens pin the comment lines too.

const hostWorkloadName = (workload: string | undefined, name: string | undefined): string => workload || name || "";

function hostPeerComment(id: PeerIdentity, peerIP: string, selector: string): string {
  const who = `${id.namespace ?? ""}/${id.service ? `svc/${id.service}` : hostWorkloadName(id.workload, id.podName)}`;
  return `host-network peer ${who} on node ${id.node || peerIP} — ${selector} cannot match host traffic`;
}

function hostTargetWarning(pod: PodInfo, kind: string, selector: string): string[] {
  return [
    `WARNING: ${pod.namespace}/${hostWorkloadName(pod.workload, pod.name)} runs with hostNetwork: true. A ${kind} ${selector} cannot select`,
    "host-network pods; this policy will have no effect. Use a CiliumClusterwideNetworkPolicy",
    "with a nodeSelector (host firewall) instead.",
  ];
}

// Both entities: `host` is the local node, `remote-node` every other node,
// and the peer may sit on either.
const HOST_ENTITIES = ["host", "remote-node"];

// ---- Selector labels ---------------------------------------------------------
//
// A selector is only as stable as the labels in it. The broker record carries
// the owning workload's selector (workload_selector_labels) for Deployment,
// StatefulSet and DaemonSet pods: it is the same across rollouts and is used
// whenever it is usable. A policy built on it applies to every pod carrying
// those labels although its rules come from one pod's traffic; the header
// says so.
//
// Any other pod (a Job or CronJob run, an Argo Rollouts pod, a pod owned by
// an operator's own kind, one whose owner lookup failed) is selected by its
// own labels, exactly as before. No label is taken out: what is left can be
// shared with other workloads, and a selector that matches more pods than the
// one observed is worse than one that stops matching. Such a selector does
// stop matching when one of its labels changes, as pod-template-hash does on
// every rollout (issue #1494), so the policy says so: a WARNING block in the
// header for the target, a line above the rule for a peer. The peer's line is
// a WARNING when its labels include a known per-revision key: when that label
// changes, traffic that was observed is denied.
//
// The notes are opt-in (SelectorNoteOptions). The tool handler asks for them;
// a bare generator call emits none, which is the output the goldens shared
// with the broker pin. Mirrors advisor pkg/network/selector_labels.go and
// frontend utils/selectorLabels.ts: identical choice, identical wording,
// because test/fixtures/generators/networkpolicy/selector_labels.json pins
// all three.

/** Ask the generators and the peer resolver to say what each selector is. */
export interface SelectorNoteOptions { selectorNotes?: boolean }

// Label keys known to name one pod, run or revision rather than a workload:
// the broker's INSTANCE_LABELS (profile_export.rs), the Argo Rollouts hash and
// the Job labels. The list decides what a WARNING names and whether a stored
// selector is trusted. It never changes which labels a selector is built from.
export const REVISION_LABEL_KEYS: ReadonlySet<string> = new Set([
  "pod-template-hash",
  "rollouts-pod-template-hash",
  "controller-revision-hash",
  "pod-template-generation",
  "statefulset.kubernetes.io/pod-name",
  "apps.kubernetes.io/pod-index",
  "controller-uid",
  "batch.kubernetes.io/controller-uid",
  "job-name",
  "batch.kubernetes.io/job-name",
  "batch.kubernetes.io/job-completion-index",
]);

/** The known per-revision keys among `labels`, sorted. */
export function revisionKeysIn(labels: Record<string, string>): string[] {
  return Object.keys(labels).filter((k) => REVISION_LABEL_KEYS.has(k)).sort(bytewise);
}

/**
 * A stored workload selector that can be used as a selector for a pod with
 * these labels, or null: a non-empty JSON object whose values are all
 * strings, that names no per-revision key, and that the pod's own labels
 * contain, key for key and value for value. It is used whole or not at all,
 * since dropping the entries that do not parse would leave one that matches
 * more pods. A ReplicaSet's own selector carries pod-template-hash, and one
 * that reached the record would be no more stable than the pod's labels. A
 * selector the pod's labels do not contain does not select the pod, whatever
 * the record says: the labels changed after it was stored, or the record
 * holds no labels to check it against.
 */
export function usableWorkloadSelector(v: unknown, podLabels: Record<string, string> | null | undefined): Record<string, string> | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const entries = Object.entries(v);
  if (entries.length === 0) return null;
  if (entries.some(([k, val]) => typeof val !== "string" || REVISION_LABEL_KEYS.has(k) || podLabels?.[k] !== val)) return null;
  return v as Record<string, string>;
}

interface TargetSelector { labels: Record<string, string>; fromWorkload: boolean }

// The labels the policy's own selector is built from: the stored workload
// selector when usable, else the pod's labels as they are (possibly none).
function targetSelector(pod: PodInfo): TargetSelector {
  const stored = usableWorkloadSelector(pod.workloadSelectorLabels, pod.labels);
  return stored ? { labels: stored, fromWorkload: true } : { labels: pod.labels, fromWorkload: false };
}

// " Deployment/web", " web" when the kind is unknown, "" when neither is.
const workloadRef = (kind: string | null | undefined, name: string | undefined): string =>
  (kind && name ? ` ${kind}/${name}` : name ? ` ${name}` : "");

// The header block saying what the target's selector is. Line breaks are
// fixed so every generator emits the same lines.
function targetSelectorComments(pod: PodInfo, sel: TargetSelector): string[] {
  const who = `${pod.namespace}/${pod.name}`;
  if (sel.fromWorkload) {
    return [
      `${who} is selected by the selector of its workload${workloadRef(pod.workloadKind, pod.workload)}, so this policy applies to every pod carrying those labels.`,
      "Its rules come from the traffic observed on this one pod. Generate and apply the other pods' policies with it:",
      "traffic that only another of those pods makes is denied until that pod's policy allows it.",
    ];
  }
  if (Object.keys(sel.labels).length === 0) {
    return [
      `WARNING: ${who} has no labels and no usable workload selector, so the selector below is empty.`,
      "An empty selector selects every pod in the namespace: applied as it is, this policy restricts all of them.",
      "Label the pod template and generate again.",
    ];
  }
  const keys = revisionKeysIn(sel.labels);
  return [
    `WARNING: ${who} has no usable workload selector, so this policy selects it by all of its own labels`,
    keys.length > 0
      ? `and stops matching when any of them changes. These change with every rollout, run or pod: ${keys.join(", ")}.`
      : "and stops matching when any of them changes (a version, chart or role label, for example).",
    "Edit the selector down to labels that are stable and select only this workload before applying.",
  ];
}

// The line above a rule whose pod peer is selected by its own labels. A
// WARNING when those labels include a known per-revision key: the rule then
// stops matching at the peer's next rollout or run, and traffic that was
// observed is denied.
function peerSelectorComment(pod: BrokerPodListEntry, labels: Record<string, string>): string {
  const who = `peer ${pod.pod_namespace ?? ""}/${pod.pod_name ?? ""}`;
  const keys = revisionKeysIn(labels);
  return keys.length > 0
    ? `WARNING: ${who} has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: ${keys.join(", ")}; the rule then stops matching and this traffic is denied`
    : `${who} has no usable workload selector and is selected by all of its own labels; the rule stops matching when any of them changes`;
}

// A policy port: a number, or a named container port (a named targetPort).
interface Port { port: number | string; protocol: string }
// One rule per (peer IP, attributed identity): the ports that peer was
// observed on, the identity it resolved to, and the time_stamps of the rows
// folded in (the newest is quoted in the unattributed-peer comment).
// `unmapped` are observed Service ports spec.ports could not map to a targetPort.
interface Rule { peerIP: string; key: string; identity: PeerIdentity | null; ports: Port[]; stamps: string[]; unmapped: Port[] }

// Decimal digits only, 1-65535, as the advisor (strconv.Atoi after a digit
// check), the broker and the frontend parse it. Number() would also accept
// "0x50", "1e2", " 80" and "80.0", rendering ports the others skip.
export function parsePort(p: string): number | null {
  if (!/^[0-9]+$/.test(p)) return null;
  const n = Number(p);
  if (n < 1 || n > 65535) return null;
  return n;
}

// servicePortFor — the port a rule must allow for an egress flow to a peer
// observed on port/protocol, and whether it could be mapped. Mirrors advisor
// service_port.go: the controller records egress from the socket, which
// under kube-proxy still holds the ClusterIP and the Service port (the DNAT
// happens later, in conntrack), while NetworkPolicy and Cilium match the
// backend pod after translation. So a Service peer's port is mapped through
// spec.ports (port AND protocol, protocol defaulting to TCP) to its
// targetPort: a number as is, a name as the named port, omitted (or
// unusable) = the port. A named targetPort on a Service backed by
// host-network pods is resolved through the backends' container ports (name
// AND protocol) to every distinct number, since the rule's ipBlock / host
// entity peer has no endpoints to resolve a name against; an unresolvable
// name is unmapped. No match, or no ports known, keeps the observed port and
// reports it unmapped (the rule gets a comment). Non-Service peers are
// returned unchanged.
const protocolOrTCP = (p: unknown): unknown => (typeof p === "string" && p !== "" ? p : "TCP");

export function servicePortFor(id: PeerIdentity | null, port: number, protocol: string): { ports: (number | string)[]; mapped: boolean } {
  if (!id?.svcPorts) return { ports: [port], mapped: true };
  for (const sp of id.svcPorts.ports ?? []) {
    if (sp.port !== port || protocolOrTCP(sp.protocol) !== protocol) continue;
    const t = sp.targetPort;
    if (typeof t === "string" && t !== "") {
      if (id.hostNetwork !== true || !id.service) return { ports: [t], mapped: true };
      const nums = [...new Set((id.backendPorts ?? [])
        .filter((cp) => cp.name === t && protocolOrTCP(cp.protocol) === protocol)
        .map((cp) => cp.containerPort)
        .filter((n): n is number => typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 65535))]
        .sort((a, b) => a - b);
      return nums.length > 0 ? { ports: nums, mapped: true } : { ports: [port], mapped: false };
    }
    if (typeof t === "number" && Number.isInteger(t) && t >= 1 && t <= 65535) return { ports: [t], mapped: true };
    return { ports: [port], mapped: true };
  }
  return { ports: [port], mapped: false };
}

// unmappedPortComments — one line per unmapped Service port, in port order,
// deduplicated. Wording pinned by the goldens (advisor service_port.go).
function unmappedPortComments(id: PeerIdentity | null, unmapped: Port[]): string[] {
  if (!id?.svcPorts || unmapped.length === 0) return [];
  const svc = `${id.svcPorts.namespace}/svc/${id.svcPorts.name}`;
  return dedupePorts(unmapped).map((p) =>
    `service ${svc}: port ${p.port}/${p.protocol} could not be mapped to a targetPort; allowing the Service port as observed`);
}

// The comment lines above a rule: the peer's own comment, then one per
// unmapped Service port.
function ruleComments(r: Rule, peerComment: string): string[] {
  return [...(peerComment ? [peerComment] : []), ...unmappedPortComments(r.identity, r.unmapped)];
}

// identityKey groups rows for the same IP that resolved to the same rendering
// and orders sibling groups. Derived from what is RENDERED, so the advisor,
// this port and the frontend compute the same key from the same broker data:
//   "cidr"                          unresolved / external
//   "unattributed"                  guarded out
//   "host:<ns>/<workload-or-pod>"   host-network pod
//   "host:<ns>/svc/<name>"          Service backed by host-network pods
//   "sel:<ns>:k1=v1,k2=v2"          selector peer (labels sorted bytewise)
export function identityKey(id: PeerIdentity | null): string {
  if (!id) return "cidr";
  if (id.unattributed) return "unattributed";
  if (id.hostNetwork === true) {
    return `host:${id.namespace ?? ""}/${id.service ? `svc/${id.service}` : hostWorkloadName(id.workload, id.podName)}`;
  }
  if (id.selector && Object.keys(id.selector).length > 0) {
    const labels = Object.entries(id.selector).map(([k, v]) => `${k}=${v}`).sort(bytewise).join(",");
    return `sel:${id.namespace ?? ""}:${labels}`;
  }
  return "cidr";
}

const bytewise = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

// mergeOrAppendRule — group by (peer IP, identity), dedup (port,protocol).
// Mirrors mergeOrAppendResolvedRule in types.go: flows from two different
// peers that held the same IP at different times never merge into one rule.
// `unmapped` is the observed Service port when it could not be mapped to a
// targetPort (advisor noteUnmappedPort).
function mergeOrAppend(rules: Rule[], peer: string, identity: PeerIdentity | null, port: number | string, protocol: string, timeStamp: string, unmapped?: Port): void {
  const key = identityKey(identity);
  let rule = rules.find((r) => r.peerIP === peer && r.key === key);
  if (rule) {
    if (timeStamp) rule.stamps.push(timeStamp);
    if (!rule.ports.some((p) => p.port === port && p.protocol === protocol)) rule.ports.push({ port, protocol });
  } else {
    rule = { peerIP: peer, key, identity, ports: [{ port, protocol }], stamps: timeStamp ? [timeStamp] : [], unmapped: [] };
    rules.push(rule);
  }
  if (unmapped) rule.unmapped.push(unmapped);
}

// deduplicatePorts — numeric ports ascending, then named ports bytewise, then
// protocol; drop dups. Mirrors the Go helper that keeps regenerated YAML
// diff-stable.
function comparePorts(a: Port, b: Port): number {
  if (typeof a.port === "number" && typeof b.port === "number") {
    if (a.port !== b.port) return a.port - b.port;
  } else if (typeof a.port === "number") {
    return -1;
  } else if (typeof b.port === "number") {
    return 1;
  } else if (a.port !== b.port) {
    return bytewise(a.port, b.port);
  }
  return bytewise(a.protocol, b.protocol);
}

function dedupePorts(ports: Port[]): Port[] {
  const seen = new Set<string>();
  const out: Port[] = [];
  for (const p of [...ports].sort(comparePorts)) {
    const k = `${p.port}/${p.protocol}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(p);
  }
  return out;
}

const standardLabels = (pod: string, resourceType: string) => ({
  "app.kubernetes.io/name": pod,
  "app.kubernetes.io/component": resourceType,
  "app.kubernetes.io/part-of": "kguardian",
});

// processTrafficRules — split observed flows into ingress/egress peer rules.
// Ingress peer = traffic_in_out_ip, port = our pod_port. Egress peer =
// traffic_in_out_ip, port = traffic_in_out_port. Self-traffic + empty peers
// dropped. Mirrors the Go generators (shared by standard + cilium).
//
// Every row is attributed on its own (stored identity, else by IP under the
// start-time guard — see resolvePeerRow) so an IP that was held by two peers
// over the retention window yields two rules, never one merged under
// whichever pod holds the IP today.
async function processTrafficRules(traffic: TrafficRow[], pod: PodInfo, resolve: PeerResolver): Promise<{ ingress: Rule[]; egress: Rule[] }> {
  const ingress: Rule[] = [];
  const egress: Rule[] = [];
  for (const t of traffic) {
    const peer = t.traffic_in_out_ip ?? "";
    if (!peer || peer === pod.ip) continue;
    const protocol = (t.ip_protocol ?? "TCP").toUpperCase();
    const type = (t.traffic_type ?? "").toUpperCase();
    const timeStamp = t.time_stamp ?? "";
    if (type === "INGRESS") {
      const port = parsePort(t.pod_port ?? "");
      if (port === null) continue;
      const id = await resolve(peer, { peer: storedPeerOf(t), timeStamp });
      mergeOrAppend(ingress, peer, id, port, protocol, timeStamp);
    } else if (type === "EGRESS") {
      const port = parsePort(t.traffic_in_out_port ?? "");
      if (port === null) continue;
      const id = await resolve(peer, { peer: storedPeerOf(t), timeStamp });
      // A Service peer was observed pre-DNAT on its Service port; the rule
      // must allow the backend targetPort (servicePortFor).
      const allowed = servicePortFor(id, port, protocol);
      for (const p of allowed.ports) {
        mergeOrAppend(egress, peer, id, p, protocol, timeStamp, allowed.mapped ? undefined : { port, protocol });
      }
    }
  }
  return { ingress, egress };
}

// Peers are ordered by the RAW observed IP string, byte for byte, because that
// is what the advisor's sort.Strings does — not family-grouped, not numeric, and
// deliberately not canonicalized first. Canonicalization happens later, in
// peerCIDR at emit time; normalizing before the sort would reorder any peer
// whose observed text differs from its canonical form and silently desync the
// rule order from the goldens. Sibling rules for one IP (two identities) are
// then ordered by identity key, again bytewise.
//
// The comparison must be bytewise. localeCompare (used here previously) is
// collation-aware: it treats ":" as ignorable punctuation and orders case
// before byte value, so it disagrees with Go on ordinary input — given
// 10.96.0.10, fd00::7 and fd00:96::a it yields fd00::7 before fd00:96::a, where
// Go yields the reverse. For ASCII, comparing UTF-16 code units as below is
// identical to Go comparing UTF-8 bytes.
function sortedPeers(rules: Rule[]): Rule[] {
  return [...rules].sort((a, b) => bytewise(a.peerIP, b.peerIP) || bytewise(a.key, b.key));
}

// ---- Peer CIDR ---------------------------------------------------------------
//
// Two invariants, both of which must agree with the advisor's Go reference
// (common.HostCIDR) since both are compared against the same goldens:
//
//  1. The host mask follows the address family. /32 pins exactly one IPv4
//     address, but the same /32 on an IPv6 address leaves 96 host bits free -
//     it would widen a rule meant for one peer into one covering 2^96
//     addresses. IPv6 peers are emitted as /128.
//
//  2. The emitted address is CANONICAL, not the observed text. Go returns
//     addr.String(); Rust returns IpAddr::to_string(); the Controller and
//     Broker already hold to that form. Canonical means lowercase hex, no
//     leading zeros in a group, and the longest run of two or more zero groups
//     collapsed to "::" (leftmost wins a tie) - RFC 5952. Emitting the raw
//     observed string would pass goldens written in canonical form and then
//     disagree with every other component on a real cluster.
//
// node:net's isIP() can validate but cannot canonicalize, so the address is
// parsed here. This is deliberately kept logically identical to the peerCIDR
// helper in frontend/src/utils/ipCidr.ts - the two packages cannot share a
// module, so they share semantics instead.

// Strict dotted quad. Leading zeros are rejected as octal-ambiguous, matching
// Go's net.ParseIP (which has rejected them since 1.17).
const IPV4_OCTET_RE = /^(0|[1-9]\d{0,2})$/;
const IPV6_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;

/** Parse a dotted quad into its four octets, or null. */
function parseIPv4(ip: string): number[] | null {
  const octets = ip.split(".");
  if (octets.length !== 4) return null;
  const out: number[] = [];
  for (const octet of octets) {
    if (!IPV4_OCTET_RE.test(octet)) return null;
    const n = Number(octet);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

/** Parse an IPv6 literal into its eight 16-bit groups, or null. */
function parseIPv6(ip: string): number[] | null {
  // A zone ID scopes an address to one interface; it is not addressable from
  // another host and so is never a valid policy peer.
  if (ip.includes("%")) return null;

  const halves = ip.split("::");
  if (halves.length > 2) return null; // "::" may appear at most once
  const compressed = halves.length === 2;

  // Groups written out explicitly, split across the two sides of any "::".
  const sides: number[][] = [[], []];
  for (let i = 0; i < halves.length; i++) {
    if (halves[i] === "") continue; // the empty side of a leading/trailing "::"
    const segments = halves[i].split(":");
    for (let j = 0; j < segments.length; j++) {
      const segment = segments[j];
      if (segment.includes(".")) {
        // A dotted quad is only legal as the very last group of the address,
        // where it occupies the final two 16-bit groups.
        if (i !== halves.length - 1 || j !== segments.length - 1) return null;
        const quad = parseIPv4(segment);
        if (quad === null) return null;
        sides[i].push((quad[0] << 8) | quad[1], (quad[2] << 8) | quad[3]);
        continue;
      }
      if (!IPV6_GROUP_RE.test(segment)) return null;
      sides[i].push(parseInt(segment, 16));
    }
  }

  const [head, tail] = sides;
  if (!compressed) return head.length === 8 ? head : null;
  // "::" must stand in for at least one omitted group.
  const omitted = 8 - head.length - tail.length;
  if (omitted < 1) return null;
  return [...head, ...new Array<number>(omitted).fill(0), ...tail];
}

// Serialize eight groups to the RFC 5952 canonical form, matching Go's
// net.IP.String(): lowercase, no leading zeros, longest run of two or more zero
// groups collapsed to "::". A single zero group is never collapsed.
function formatIPv6(groups: number[]): string {
  let bestStart = -1;
  let bestLen = 1; // a run must exceed one group to be worth collapsing
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    // Strictly greater, so the leftmost of two equal-length runs wins.
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }

  const hex = (g: number) => g.toString(16);
  if (bestStart === -1) return groups.map(hex).join(":");
  const head = groups.slice(0, bestStart).map(hex).join(":");
  const tail = groups.slice(bestStart + bestLen).map(hex).join(":");
  return `${head}::${tail}`;
}

// An IPv4-mapped address (::ffff:a.b.c.d) is an IPv4 address in IPv6 clothing.
// Go's To4() unwraps it, so HostCIDR gives it a /32 and prints it as a dotted
// quad; we match that. The Controller un-maps these before they reach the
// database, so this is defence in depth - but defence in depth that disagreed
// with the reference implementation would be worthless.
function mappedIPv4(groups: number[]): string | null {
  for (let i = 0; i < 5; i++) if (groups[i] !== 0) return null;
  if (groups[5] !== 0xffff) return null;
  return [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join(".");
}

// peerCIDR - the canonical single-host CIDR for an observed peer, or null when
// the address does not parse. Callers DROP the rule on null rather than fall
// back to a malformed CIDR: kube-apiserver validates every ipBlock and rejects
// the whole policy if one fails to parse, so a single bad observed row would
// otherwise take every legitimate rule down with it. Dropping fails closed -
// the peer we could not describe is simply not allowed.
function peerCIDR(ip: string): string | null {
  const v4 = parseIPv4(ip);
  if (v4 !== null) return `${v4.join(".")}/32`;

  const groups = parseIPv6(ip);
  if (groups === null) return null;

  const mapped = mappedIPv4(groups);
  if (mapped !== null) return `${mapped}/32`;
  return `${formatIPv6(groups)}/128`;
}

// ---- Standard NetworkPolicy --------------------------------------------------

// standardPeer renders one attributed peer as its NetworkPolicy peer set.
// Every path yields exactly one peer except a Service backed by host-network
// pods, which yields one ipBlock per backend node IP (the post-DNAT
// destinations — never the ClusterIP). null ⇒ drop the rule. `comment` is
// non-empty for host-network peers, which are pinned by node IP (no
// namespaceSelector) because no podSelector can match them, for unattributed
// peers (pinned by IP because no pod can be proven to have held it at flow
// time; `at` is the newest row time_stamp, quoted verbatim), and for a pod
// peer selected by its own labels when the resolver was asked for notes.
function standardPeer(ip: string, id: PeerIdentity | null, at: string): { peers: Record<string, unknown>[]; comment: string } | null {
  if (id?.unattributed) {
    const cidr = peerCIDR(ip);
    return cidr === null ? null : { peers: [{ ipBlock: { cidr } }], comment: unattributedPeerComment(ip, at) };
  }
  if (id?.hostNetwork === true) {
    const comment = hostPeerComment(id, ip, "podSelector");
    if (id.service) {
      const cidrs = (id.backendIPs ?? []).map(peerCIDR).filter((c): c is string => c !== null);
      return cidrs.length === 0 ? null : { peers: cidrs.map((cidr) => ({ ipBlock: { cidr } })), comment };
    }
    const cidr = peerCIDR(ip);
    return cidr === null ? null : { peers: [{ ipBlock: { cidr } }], comment };
  }
  if (id && id.selector && Object.keys(id.selector).length > 0) {
    return {
      peers: [{
        podSelector: { matchLabels: id.selector },
        namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": id.namespace ?? "" } },
      }],
      comment: id.selectorNote ?? "",
    };
  }
  const cidr = peerCIDR(ip);
  return cidr === null ? null : { peers: [{ ipBlock: { cidr } }], comment: "" };
}

function standardRules(rules: Rule[], key: "from" | "to", comments: Record<number, string[]>): unknown[] {
  const out: unknown[] = [];
  for (const r of sortedPeers(rules)) {
    const resolved = standardPeer(r.peerIP, r.identity, newestTimeStamp(r.stamps));
    if (resolved === null) continue; // unparseable peer IP - see peerCIDR
    for (const line of ruleComments(r, resolved.comment)) addRuleComment(comments, out.length, line);
    out.push({
      [key]: resolved.peers,
      ports: dedupePorts(r.ports).map((p) => ({ protocol: p.protocol, port: p.port })),
    });
  }
  return out;
}

/** generateNetworkPolicy without the comments — kept for existing callers. */
export async function generateNetworkPolicy(
  pod: PodInfo, traffic: TrafficRow[], resolve: PeerResolver,
): Promise<Record<string, unknown>> {
  return (await generateNetworkPolicyWithComments(pod, traffic, resolve)).policy;
}

export async function generateNetworkPolicyWithComments(
  pod: PodInfo, traffic: TrafficRow[], resolve: PeerResolver, opts: SelectorNoteOptions = {},
): Promise<GeneratedPolicy> {
  const { ingress, egress } = await processTrafficRules(traffic, pod, resolve);
  const comments = newComments();
  if (pod.hostNetwork === true) comments.header.push(...hostTargetWarning(pod, "NetworkPolicy", "podSelector"));
  const target = targetSelector(pod);
  if (opts.selectorNotes) comments.header.push(...targetSelectorComments(pod, target));

  if (ingress.length === 0 && egress.length === 0) {
    return {
      policy: {
        apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy",
        metadata: { name: `${pod.name}-standard-policy-deny-all`, namespace: pod.namespace, labels: standardLabels(pod.name, "standard-policy-deny-all") },
        // No empty ingress/egress arrays: the advisor's Go type omitempties them,
        // so the emitted YAML carries only policyTypes for a default-deny.
        spec: { podSelector: { matchLabels: target.labels }, policyTypes: ["Ingress", "Egress"] },
      },
      comments,
    };
  }

  const spec: Record<string, unknown> = { podSelector: { matchLabels: target.labels }, policyTypes: [] as string[] };
  const types: string[] = [];
  // The policyType is driven by the direction being OBSERVED, not by the rule
  // list surviving: if every peer in a direction dropped out (unparseable IPs),
  // the direction stays default-denied and the empty list is omitted, matching
  // the advisor's omitempty serialization.
  if (ingress.length > 0) {
    types.push("Ingress");
    const rules = standardRules(ingress, "from", comments.ingress);
    if (rules.length > 0) spec.ingress = rules;
  }
  if (egress.length > 0) {
    types.push("Egress");
    const rules = standardRules(egress, "to", comments.egress);
    if (rules.length > 0) spec.egress = rules;
  }
  spec.policyTypes = types;

  return {
    policy: {
      apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy",
      metadata: { name: `${pod.name}-standard-policy`, namespace: pod.namespace, labels: standardLabels(pod.name, "standard-policy") },
      spec,
    },
    comments,
  };
}

// ---- Cilium NetworkPolicy ----------------------------------------------------

const k8sPrefixed = (labels: Record<string, string>): Record<string, string> =>
  Object.fromEntries(Object.entries(labels).map(([k, v]) => [`k8s:${k}`, v]));

// Exactly one of endpoints / entities / cidr is set; none when the IP is
// unparseable (ciliumRules drops the rule, since a Cilium rule with no peer
// field selects ALL peers). `comment` is the line above the rule, "" for none.
interface CiliumPeer { endpoints?: unknown[]; entities?: string[]; cidr?: string[]; comment: string }

// Cilium attaches every pod endpoint's namespace as this (source-prefixed)
// label. An endpoint selector WITHOUT it is scoped to the policy's own
// namespace, so a cross-namespace peer rendered from its labels alone matches
// nothing and the flow is denied (media/maintainerr → downloads/sonarr).
const CILIUM_NAMESPACE_LABEL = "k8s:io.kubernetes.pod.namespace";

// peerEndpointSelector — the from/toEndpoints selector for a peer with the
// given labels living in peerNamespace, relative to the policy's namespace.
// Same-namespace peers are unchanged; an unknown peer namespace cannot be
// fixed here and is logged. Mirrors advisor createPeerEndpointSelector.
function peerEndpointSelector(labels: Record<string, string>, peerNamespace: string | undefined, policyNamespace: string): Record<string, string> {
  const matchLabels = k8sPrefixed(labels);
  if (!peerNamespace) {
    log.warn(`peer namespace unknown for labels ${JSON.stringify(labels)}; Cilium endpoint selector is scoped to namespace ${policyNamespace} and will not match a cross-namespace peer`);
    return matchLabels;
  }
  if (peerNamespace !== policyNamespace) matchLabels[CILIUM_NAMESPACE_LABEL] = peerNamespace;
  return matchLabels;
}

// ciliumPeer renders one attributed peer as its Cilium peer field. An
// unattributed peer is a CIDR with a comment — never a selector for the pod
// that holds the IP today.
function ciliumPeer(ip: string, id: PeerIdentity | null, at: string, policyNamespace: string): CiliumPeer {
  if (id?.unattributed) {
    const cidr = peerCIDR(ip);
    return cidr === null ? { comment: "" } : { cidr: [cidr], comment: unattributedPeerComment(ip, at) };
  }
  if (id?.hostNetwork === true) {
    // A host-network pod is not a Cilium endpoint; it carries the node's
    // identity. Select that identity rather than labels nothing will match.
    return { entities: [...HOST_ENTITIES], comment: hostPeerComment(id, ip, "endpointSelector") };
  }
  if (id && id.selector && Object.keys(id.selector).length > 0) {
    return { endpoints: [{ matchLabels: peerEndpointSelector(id.selector, id.namespace, policyNamespace) }], comment: id.selectorNote ?? "" };
  }
  const cidr = peerCIDR(ip);
  return cidr === null ? { comment: "" } : { cidr: [cidr], comment: "" };
}

const portsKey = (ports: Port[]): string => ports.map((p) => `${p.port}/${p.protocol}`).join(",");

// Host-network peers collapse into ONE entities rule per distinct port list
// (the entities already cover every node): the rule sits where the first such
// peer fell in sorted-IP order, and later same-port peers only add their
// comment line to it. Mirrors transformToCilium{Ingress,Egress}Rules in Go.
function ciliumRules(
  rules: Rule[], dir: "ingress" | "egress", comments: Record<number, string[]>, policyNamespace: string,
): unknown[] {
  const out: unknown[] = [];
  const entityRuleByPorts = new Map<string, number>();
  for (const r of sortedPeers(rules)) {
    const peer = ciliumPeer(r.peerIP, r.identity, newestTimeStamp(r.stamps), policyNamespace);
    const rule: Record<string, unknown> = {};
    const epKey = dir === "ingress" ? "fromEndpoints" : "toEndpoints";
    const entKey = dir === "ingress" ? "fromEntities" : "toEntities";
    const cidrKey = dir === "ingress" ? "fromCIDR" : "toCIDR";
    const ports = dedupePorts(r.ports);
    if (peer.endpoints) rule[epKey] = peer.endpoints;
    else if (peer.entities) {
      const key = portsKey(ports);
      const existing = entityRuleByPorts.get(key);
      if (existing !== undefined) {
        for (const line of ruleComments(r, peer.comment)) addRuleComment(comments, existing, line);
        continue;
      }
      entityRuleByPorts.set(key, out.length);
      rule[entKey] = peer.entities;
    }
    else if (peer.cidr) rule[cidrKey] = peer.cidr;
    else continue;
    // One PortRule per port, as the advisor's convertPortsToCiliumPortRules
    // emits them (a rule seen on several ports used to get a single PortRule
    // listing them all: equivalent to Cilium, but not the golden).
    rule.toPorts = ports.map((p) => ({ ports: [{ port: String(p.port), protocol: p.protocol }] }));
    for (const line of ruleComments(r, peer.comment)) addRuleComment(comments, out.length, line);
    out.push(rule);
  }
  return out;
}

/** generateCiliumPolicy without the comments — kept for existing callers. */
export async function generateCiliumPolicy(
  pod: PodInfo, traffic: TrafficRow[], resolve: PeerResolver,
): Promise<Record<string, unknown>> {
  return (await generateCiliumPolicyWithComments(pod, traffic, resolve)).policy;
}

export async function generateCiliumPolicyWithComments(
  pod: PodInfo, traffic: TrafficRow[], resolve: PeerResolver, opts: SelectorNoteOptions = {},
): Promise<GeneratedPolicy> {
  const { ingress, egress } = await processTrafficRules(traffic, pod, resolve);
  const target = targetSelector(pod);
  const endpointSelector = { matchLabels: k8sPrefixed(target.labels) };
  const comments = newComments();
  if (pod.hostNetwork === true) comments.header.push(...hostTargetWarning(pod, "CiliumNetworkPolicy", "endpointSelector"));
  if (opts.selectorNotes) comments.header.push(...targetSelectorComments(pod, target));

  const ingressRules = ciliumRules(ingress, "ingress", comments.ingress, pod.namespace);
  const egressRules = ciliumRules(egress, "egress", comments.egress, pod.namespace);
  // Like the advisor, the deny-all fallback is decided on the EMITTED rules,
  // so a policy whose every peer was dropped (unparseable IP) is a deny-all
  // rather than a spec with no section. The CRD requires an ingress or egress
  // section (spec anyOf); one empty rule per direction is Cilium's "deny
  // everything" form.
  if (ingressRules.length === 0 && egressRules.length === 0) {
    return {
      policy: {
        apiVersion: "cilium.io/v2", kind: "CiliumNetworkPolicy",
        metadata: { name: `${pod.name}-cilium-policy-deny-all`, namespace: pod.namespace, labels: standardLabels(pod.name, "cilium-policy-deny-all") },
        spec: {
          endpointSelector, description: `Default-deny Cilium network policy for pod ${pod.name}`,
          enableDefaultDeny: { ingress: true, egress: true }, ingress: [{}], egress: [{}],
        },
        status: {},
      },
      comments,
    };
  }

  const spec: Record<string, unknown> = {
    endpointSelector,
    description: `Cilium network policy for pod ${pod.name} generated by kguardian`,
  };
  if (ingressRules.length > 0) spec.ingress = ingressRules;
  if (egressRules.length > 0) spec.egress = egressRules;

  return {
    policy: { apiVersion: "cilium.io/v2", kind: "CiliumNetworkPolicy", metadata: { name: `${pod.name}-cilium-policy`, namespace: pod.namespace, labels: standardLabels(pod.name, "cilium-policy") }, spec, status: {} },
    comments,
  };
}

// ---- Peer attribution (CONTRACT v4) -------------------------------------------
//
// pod_traffic rows store the peer IP, and pod IPs are recycled constantly.
// Resolving the IP against today's pod table names whoever holds the IP NOW,
// not whoever held it when the flow happened — autobrr was drawn talking to
// cmangos-database because it inherited a CronJob pod's IP months later.
// Mirrors advisor pkg/network/peer.go exactly (the goldens pin both):
//
//  1. A row the broker resolved at ingest (peer_kind set) is used verbatim;
//     the IP is never looked up again.
//  2. Otherwise the peer is resolved by IP under the START-TIME GUARD: a pod
//     whose started_at is later than the row's time_stamp cannot have been
//     the peer. Candidates are every known pod record holding the IP; alive
//     ones are preferred, then the newest start. If pods held the IP but none
//     survives the guard the peer is UNATTRIBUTED.

/** The broker /svc/ip record fields the resolver reads. */
export interface BrokerServiceRecord {
  svc_name?: string; svc_namespace?: string;
  service_spec?: { spec?: { selector?: Record<string, string>; ports?: BrokerServicePort[] | null } };
}

/**
 * The broker reads peer resolution needs. serviceByIP / podByIP resolve to
 * null for a 404 or any error; pods() is fetched once per resolver.
 */
export interface PeerLookup {
  serviceByIP(ip: string): Promise<BrokerServiceRecord | null>;
  podByIP(ip: string): Promise<BrokerPodListEntry | null>;
  pods(): Promise<BrokerPodListEntry[]>;
}

// Broker timestamps are naive UTC ("2026-07-23T10:00:00.123456", no zone).
// Date.parse treats a zone-less date-time as LOCAL time, so a "Z" is appended
// when no designator is present. RFC 3339 with a zone is accepted as is.
const ZONE_RE = /(?:[zZ]|[+-]\d{2}:?\d{2})$/;

/** Parse a broker timestamp to epoch ms, or null when empty/unparseable. */
export function parseBrokerTime(s: string | null | undefined): number | null {
  const text = (s ?? "").trim();
  if (!text) return null;
  // Guard against date-only or free-text values Date.parse would still accept.
  if (!/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/.test(text)) return null;
  const ms = Date.parse(ZONE_RE.test(text) ? text : `${text}Z`);
  return Number.isNaN(ms) ? null : ms;
}

// excludedByGuard — the start-time guard for a by-IP candidate: given a row
// time_stamp, only a pod with a KNOWN start that is not after the flow can
// have been the peer. An unknown started_at is excluded too — every live pod
// has one within a minute of the broker upgrade, so NULL means a ghost row
// or a Pending pod, and on cluster-00 such rows absorbed old flows. With no
// row time_stamp there is nothing to compare and the candidate stays.
//
// A DEAD candidate must additionally have been alive at flow time: its
// record time_stamp (last written — when it was seen alive or marked dead)
// must be at or after the row time_stamp. A completed Job pod with an old
// start would otherwise absorb every later flow on its recycled IP. A dead
// row with an unknown time_stamp is excluded.
function excludedByGuard(c: BrokerPodListEntry, timeStamp: string): boolean {
  const flow = parseBrokerTime(timeStamp);
  if (flow === null) return false;
  const start = parseBrokerTime(c.started_at);
  if (start === null || start > flow) return true;
  if (c.is_dead === true) {
    const seen = parseBrokerTime(c.time_stamp);
    return seen === null || seen < flow;
  }
  return false;
}

// newestTimeStamp — the newest of the given broker timestamps, returned
// VERBATIM (no reformatting, so every implementation prints the same text).
// Unparseable values are ignored; ties keep the first seen.
export function newestTimeStamp(stamps: string[]): string {
  let best = "";
  let bestMs: number | null = null;
  for (const s of stamps) {
    const ms = parseBrokerTime(s);
    if (ms === null) continue;
    if (bestMs === null || ms > bestMs) { best = s; bestMs = ms; }
  }
  return best;
}

export function unattributedPeerComment(ip: string, at: string): string {
  return at ? `unattributed peer ${ip} at ${at}` : `unattributed peer ${ip}`;
}

// Newest-first over known timestamps, unknown last; 0 when equal/both unknown.
function compareTimesDesc(a: string | null | undefined, b: string | null | undefined): number {
  const ta = parseBrokerTime(a);
  const tb = parseBrokerTime(b);
  if (ta !== null && tb !== null) return tb - ta;
  if (ta !== null) return -1;
  if (tb !== null) return 1;
  return 0;
}

function podHoldsIP(p: BrokerPodListEntry, ip: string): boolean {
  return p.pod_ip === ip || (p.pod_ips ?? []).includes(ip);
}

/** The policy identity of a pod record: host-network, its workload's stored
 *  selector, its own labels, or null (CIDR). With selectorNotes an identity
 *  built from the pod's own labels carries the line that says so. */
export function podIdentity(pod: BrokerPodListEntry, opts: SelectorNoteOptions = {}): PeerIdentity | null {
  if (pod.host_network === true) {
    return {
      hostNetwork: true, namespace: pod.pod_namespace, podName: pod.pod_name,
      workload: pod.workload_name, node: pod.node_name || pod.pod_obj?.spec?.nodeName,
    };
  }
  const labels = pod.pod_obj?.metadata?.labels;
  const stored = usableWorkloadSelector(pod.workload_selector_labels, labels);
  if (stored) return { selector: stored, namespace: pod.pod_namespace };
  if (labels && Object.keys(labels).length > 0) {
    return { selector: labels, namespace: pod.pod_namespace, ...(opts.selectorNotes && { selectorNote: peerSelectorComment(pod, labels) }) };
  }
  return null;
}

/**
 * choosePeerCandidate applies the start-time guard and the broker's
 * precedence: drop candidates with an unknown start or one after the flow
 * (see excludedByGuard); prefer alive; then the newest started_at; then the
 * newest record; then ns/name for stability. null when the guard removed
 * every candidate.
 */
export function choosePeerCandidate(candidates: BrokerPodListEntry[], timeStamp: string): BrokerPodListEntry | null {
  const kept = candidates.filter((c) => !excludedByGuard(c, timeStamp));
  if (kept.length === 0) return null;
  kept.sort((a, b) =>
    Number(a.is_dead === true) - Number(b.is_dead === true)
    || compareTimesDesc(a.started_at, b.started_at)
    || compareTimesDesc(a.time_stamp, b.time_stamp)
    || bytewise(`${a.pod_namespace}/${a.pod_name}`, `${b.pod_namespace}/${b.pod_name}`));
  return kept[0];
}

const UNATTRIBUTED: PeerIdentity = { unattributed: true };

/**
 * makePeerResolver builds the PeerResolver the generators consume from the
 * broker reads. Results are memoised per (ip, stored identity, time_stamp) so
 * a pod with thousands of flows to one peer costs one resolution. `opts` is
 * handed to podIdentity.
 */
export function makePeerResolver(lookup: PeerLookup, opts: SelectorNoteOptions = {}): PeerResolver {
  const cache = new Map<string, Promise<PeerIdentity | null>>();
  let listing: Promise<BrokerPodListEntry[]> | null = null;
  const pods = (): Promise<BrokerPodListEntry[]> => {
    listing ??= lookup.pods().then((v) => (Array.isArray(v) ? v : [])).catch((err: unknown) => {
      log.warn(`cannot list pods; peer attribution falls back to the by-IP record only: ${err instanceof Error ? err.message : String(err)}`);
      return [] as BrokerPodListEntry[];
    });
    return listing;
  };
  // The broker reads depend on the IP alone; only the candidate choice is
  // time-dependent. Memoised per IP so N rows to one peer cost one fetch each.
  const memo = <T,>(fn: (ip: string) => Promise<T>): ((ip: string) => Promise<T>) => {
    const m = new Map<string, Promise<T>>();
    return (ip) => {
      let p = m.get(ip);
      if (!p) { p = fn(ip); m.set(ip, p); }
      return p;
    };
  };
  const serviceByIP = memo((ip) => lookup.serviceByIP(ip));
  const podByIP = memo((ip) => lookup.podByIP(ip));

  const serviceIdentity = async (svc: BrokerServiceRecord): Promise<PeerIdentity> => {
    const selector = svc.service_spec?.spec?.selector ?? {};
    const host = hostNetworkServiceIdentity({ svc_name: svc.svc_name, svc_namespace: svc.svc_namespace, selector }, await pods());
    const ports = svc.service_spec?.spec?.ports;
    const svcPorts = { name: svc.svc_name ?? "", namespace: svc.svc_namespace ?? "", ports: Array.isArray(ports) ? ports : [] };
    return { ...(host ?? { selector, namespace: svc.svc_namespace }), svcPorts };
  };

  // A stored identity is materialised, never re-resolved: an identity that no
  // longer exists is unattributed — re-resolving the IP would recreate the
  // bug the stored identity exists to prevent.
  const resolveStored = async (ip: string, s: StoredPeer): Promise<PeerIdentity | null> => {
    if (s.kind === "pod" || s.kind === "node") {
      if (!s.name) return null; // a bare node IP with no host-network pod: nothing to select
      const pod = (await pods()).find((p) => p.pod_name === s.name && p.pod_namespace === s.namespace
        && !(p.pod_obj?.metadata?.uid && s.uid && p.pod_obj.metadata.uid !== s.uid));
      if (!pod) {
        log.warn(`stored peer ${s.namespace}/${s.name} (${s.kind}) for IP ${ip} is no longer known; pinning the IP`);
        return UNATTRIBUTED;
      }
      return podIdentity(pod, opts);
    }
    if (s.kind === "service") {
      const svc = await serviceByIP(ip);
      const selector = svc?.service_spec?.spec?.selector;
      if (svc && svc.svc_name === s.name && svc.svc_namespace === s.namespace && selector && Object.keys(selector).length > 0) {
        return serviceIdentity(svc);
      }
      log.warn(`stored peer service ${s.namespace}/${s.name} for IP ${ip} no longer matches; pinning the IP`);
      return UNATTRIBUTED;
    }
    log.warn(`unknown stored peer kind ${JSON.stringify(s.kind)} for IP ${ip}; resolving by IP`);
    return resolveByIP(ip, "");
  };

  // Service by ClusterIP first (not recycled the way pod IPs are), then the
  // pod candidates holding the IP — the listing plus the by-IP record (the
  // same table; a stub or older broker may serve only one) — under the guard.
  const resolveByIP = async (ip: string, timeStamp: string): Promise<PeerIdentity | null> => {
    const svc = await serviceByIP(ip);
    const selector = svc?.service_spec?.spec?.selector;
    if (svc && selector && Object.keys(selector).length > 0) return serviceIdentity(svc);

    const candidates = (await pods()).filter((p) => podHoldsIP(p, ip));
    const byIP = await podByIP(ip);
    if (byIP && !candidates.some((c) => c.pod_namespace === byIP.pod_namespace && c.pod_name === byIP.pod_name)) candidates.push(byIP);
    if (candidates.length === 0) return null; // external: plain CIDR, as before
    const chosen = choosePeerCandidate(candidates, timeStamp);
    if (!chosen) {
      log.warn(`every pod that held IP ${ip} started after the flow at ${timeStamp}; leaving the peer unattributed`);
      return UNATTRIBUTED;
    }
    return podIdentity(chosen, opts);
  };

  return (ip, row) => {
    const ctx: PeerRowContext = row ?? { peer: null, timeStamp: "" };
    const stored = ctx.peer;
    const key = `${ip}\0${stored ? `${stored.kind}:${stored.namespace}/${stored.name}/${stored.uid}` : ""}\0${ctx.timeStamp}`;
    let pending = cache.get(key);
    if (!pending) {
      pending = stored ? resolveStored(ip, stored) : resolveByIP(ip, ctx.timeStamp);
      cache.set(key, pending);
    }
    return pending;
  };
}

// Words a YAML 1.1 decoder reads as a boolean or null. kubectl converts YAML
// to JSON through a 1.1 parser, and the `yaml` package emits YAML 1.2, where
// y/yes/n/no/on/off are plain strings: a port name `on` would reach the API
// server as `true`. The advisor (sigs.k8s.io/yaml) quotes them; so do we.
const YAML11_WORDS = /^(y|yes|n|no|on|off|true|false|null|~)$/i;

function quoteYaml11Words(doc: Document): void {
  visit(doc, {
    Scalar(key, node) {
      if (key !== "key" && typeof node.value === "string" && YAML11_WORDS.test(node.value)) node.type = "QUOTE_DOUBLE";
    },
  });
}

/**
 * Serialize a generated policy object to YAML for the tool response: the
 * `yaml` package's output with YAML 1.1 boolean/null words quoted, and the
 * comments (if any) attached to the document / rule nodes so the emitter
 * renders them as `# ...` lines above the header / rule.
 */
export function policyToYAML(policy: Record<string, unknown>, comments?: PolicyComments): string {
  if (!hasComments(comments)) {
    const plain = new Document(policy);
    quoteYaml11Words(plain);
    return plain.toString();
  }
  const c = comments as PolicyComments;
  const doc = new Document(policy);
  quoteYaml11Words(doc);
  const asComment = (lines: string[]) => lines.map((l) => ` ${l}`).join("\n");
  if (c.header.length > 0) doc.commentBefore = asComment(c.header);
  for (const dir of ["ingress", "egress"] as const) {
    for (const [idx, lines] of Object.entries(c[dir])) {
      const node = doc.getIn(["spec", dir, Number(idx)], true);
      if (isNode(node)) node.commentBefore = asComment(lines);
    }
  }
  return doc.toString();
}
