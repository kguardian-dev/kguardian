import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateNetworkPolicy, generateCiliumPolicy, generateNetworkPolicyWithComments, generateCiliumPolicyWithComments, makePeerResolver,
  parsePort, podIdentity, policyToYAML, revisionKeysIn, servicePortFor, usableWorkloadSelector, REVISION_LABEL_KEYS,
  type PeerResolver, type PodInfo,
} from "./networkpolicy.js";

// Peer CIDR behavior, exercised through the public generators because peerCIDR
// is module-private. This file guards llm-bridge's OWN copy of the address
// parser: frontend/src/utils/ipCidr.ts holds a logically identical one, and the
// two packages cannot share a module, so nothing but a test on each side catches
// one copy drifting from the other.
//
// The contract is the advisor's Go reference, common.HostCIDR (net.ParseIP ->
// To4 -> String): family-dependent mask, RFC 5952 canonical text, and an error
// (here, null -> drop the rule) for anything unparseable.

const pod: PodInfo = { name: "web", namespace: "prod", ip: "10.0.0.1", labels: { app: "web" } };
const noResolve: PeerResolver = async () => null;

const egressTo = (...ips: string[]) =>
  ips.map((ip) => ({ traffic_type: "EGRESS", traffic_in_out_ip: ip, traffic_in_out_port: "5432", ip_protocol: "TCP" }));

const standardCIDRs = async (ip: string): Promise<string[]> => {
  const policy = await generateNetworkPolicy(pod, egressTo(ip), noResolve) as any;
  return (policy.spec.egress ?? []).map((r: any) => r.to[0].ipBlock.cidr);
};

test("peer CIDR: host mask follows the address family", async () => {
  assert.deepEqual(await standardCIDRs("10.96.0.10"), ["10.96.0.10/32"]);
  assert.deepEqual(await standardCIDRs("fd00:96::a"), ["fd00:96::a/128"]);
});

test("peer CIDR: the emitted address is canonicalized, not passed through", async () => {
  // Uppercase hex, an uncompressed zero run, and leading zeros all normalize to
  // the same canonical text the Controller and Broker already emit.
  assert.deepEqual(await standardCIDRs("FD00::7"), ["fd00::7/128"]);
  assert.deepEqual(await standardCIDRs("fd00:0:0:0:0:0:0:7"), ["fd00::7/128"]);
  assert.deepEqual(await standardCIDRs("fd00:0000::0007"), ["fd00::7/128"]);
  assert.deepEqual(await standardCIDRs("2001:0db8:0000:0000:0000:ff00:0042:8329"), ["2001:db8::ff00:42:8329/128"]);
  // Leftmost of two equal-length zero runs is the one compressed.
  assert.deepEqual(await standardCIDRs("1:0:0:2:0:0:3:4"), ["1::2:0:0:3:4/128"]);
});

test("peer CIDR: IPv4-mapped addresses unwrap to a dotted-quad /32", async () => {
  assert.deepEqual(await standardCIDRs("::ffff:10.0.0.1"), ["10.0.0.1/32"]);
  assert.deepEqual(await standardCIDRs("::ffff:0a00:0001"), ["10.0.0.1/32"]);
  // IPv4-compatible (no ffff marker) is not unwrapped and keeps its /128.
  assert.deepEqual(await standardCIDRs("::10.0.0.1"), ["::a00:1/128"]);
});

test("standard policy: an unparseable peer drops its rule, not the whole policy", async () => {
  // A malformed ipBlock makes kube-apiserver reject the entire policy, so the
  // bad peer is dropped and the good one still gets its rule.
  const policy = await generateNetworkPolicy(
    pod,
    [...egressTo("fd00::xyz"), ...egressTo("10.96.0.10")],
    noResolve,
  ) as any;
  assert.deepEqual(policy.spec.egress.map((r: any) => r.to[0].ipBlock.cidr), ["10.96.0.10/32"]);
});

test("standard policy: a direction stays default-denied when every peer drops out", async () => {
  // policyTypes still names Egress - the direction WAS observed - but the empty
  // rule list is omitted, matching the advisor's omitempty serialization.
  const policy = await generateNetworkPolicy(pod, egressTo("fe80::1%eth0"), noResolve) as any;
  assert.deepEqual(policy.spec.policyTypes, ["Egress"]);
  assert.equal(policy.spec.egress, undefined);
});

test("cilium policy: an unparseable peer drops its rule, never one that selects every peer", async () => {
  // A Cilium rule with toPorts but neither toEndpoints nor toCIDR selects ALL
  // peers on those ports, so the bad peer's rule is dropped and the good peer
  // keeps its own.
  const policy = await generateCiliumPolicy(pod, [...egressTo("fd00::xyz"), ...egressTo("10.96.0.10")], noResolve) as any;
  assert.deepEqual(policy.spec.egress.map((r: any) => r.toCIDR), [["10.96.0.10/32"]]);
});

test("cilium policy: every peer dropped falls back to the deny-all, as the advisor does", async () => {
  // Nothing emitted in either direction is the deny-all: one empty rule per
  // direction (Cilium's default-deny form, which whitelists nothing), never a
  // spec without an ingress or egress section, which the CRD rejects.
  const policy = await generateCiliumPolicy(pod, egressTo("fd00::xyz"), noResolve) as any;
  assert.match(policy.metadata.name, /-cilium-policy-deny-all$/);
  assert.deepEqual(policy.spec.egress, [{}]);
  assert.deepEqual(policy.spec.ingress, [{}]);
});

test("cilium policy: canonical CIDR peers", async () => {
  const policy = await generateCiliumPolicy(pod, egressTo("FD00:0000::0007"), noResolve) as any;
  assert.deepEqual(policy.spec.egress[0].toCIDR, ["fd00::7/128"]);
});

// Peer ORDER is part of the golden contract and is not something the committed
// goldens can police on their own: their inputs are already canonical and each
// direction has at most one IPv6 peer, so both a correct and an incorrect
// comparator produce the same file. These two cases cover what the goldens
// cannot.

test("peer order: sorted on the RAW observed string, canonicalized only at emit", async () => {
  // Sorting after canonicalization would move this peer: raw "FD00::7" sorts
  // after "10.96.0.10" on 'F' (0x46) vs '1' (0x31), and so does canonical
  // "fd00::7" on 'f' (0x66) — but the two disagree for other inputs, and the
  // advisor sorts raw. The emitted text is canonical either way.
  const policy = await generateNetworkPolicy(pod, egressTo("FD00::7", "10.96.0.10"), noResolve) as any;
  assert.deepEqual(
    policy.spec.egress.map((r: any) => r.to[0].ipBlock.cidr),
    ["10.96.0.10/32", "fd00::7/128"],
  );
});

test("peer order: bytewise, matching Go's sort.Strings, not locale collation", async () => {
  // Regression guard for a real divergence, on entirely canonical lowercase
  // input. Bytewise, "fd00:96::a" precedes "fd00::7" because '9' (0x39) < ':'
  // (0x3a). localeCompare treats ':' as ignorable punctuation and yields the
  // reverse — silently desyncing rule order from the advisor's goldens.
  const policy = await generateCiliumPolicy(
    pod, egressTo("fd00:96::a", "10.96.0.10", "fd00::7"), noResolve,
  ) as any;
  assert.deepEqual(
    policy.spec.egress.map((r: any) => r.toCIDR[0]),
    ["10.96.0.10/32", "fd00:96::a/128", "fd00::7/128"],
  );
});

// Ports are decimal digits only, 1-65535, exactly as the advisor, broker and
// frontend parse them; Number() used to accept all of the rejected forms.
test("parsePort — decimal digits only", () => {
  for (const bad of ["", " 80", "80 ", "0x50", "0b1010", "1e2", "+80", "-80", "80.0", "0", "65536"]) {
    assert.equal(parsePort(bad), null, JSON.stringify(bad));
  }
  assert.equal(parsePort("0080"), 80);
  assert.equal(parsePort("65535"), 65535);
});

test("servicePortFor — maps through spec.ports by port and protocol", () => {
  const id = (ports?: unknown[]) => ({ selector: { app: "api" }, namespace: "prod", svcPorts: { name: "api", namespace: "prod", ports: ports as never } });
  assert.deepEqual(servicePortFor(null, 80, "TCP"), { ports: [80], mapped: true });
  assert.deepEqual(servicePortFor({ selector: { app: "x" } }, 80, "TCP"), { ports: [80], mapped: true });
  assert.deepEqual(servicePortFor(id([{ port: 80, targetPort: 8080 }]), 80, "TCP"), { ports: [8080], mapped: true });
  assert.deepEqual(servicePortFor(id([{ port: 80, protocol: "TCP", targetPort: "http" }]), 80, "TCP"), { ports: ["http"], mapped: true });
  assert.deepEqual(servicePortFor(id([{ port: 80, protocol: "TCP" }]), 80, "TCP"), { ports: [80], mapped: true });
  assert.deepEqual(servicePortFor(id([{ port: 53, protocol: "TCP", targetPort: 5354 }]), 53, "UDP"), { ports: [53], mapped: false });
  assert.deepEqual(servicePortFor(id(), 80, "TCP"), { ports: [80], mapped: false });
  // Host-network backends: a named targetPort resolves to their container port(s).
  const host = (backendPorts: unknown[]) => ({ ...id([{ port: 80, targetPort: "metrics" }]), hostNetwork: true, service: "api", backendPorts: backendPorts as never });
  assert.deepEqual(servicePortFor(host([{ name: "metrics", containerPort: 9100 }]), 80, "TCP"), { ports: [9100], mapped: true });
  assert.deepEqual(servicePortFor(host([{ name: "metrics", containerPort: 9200 }, { name: "metrics", containerPort: 9100, protocol: "TCP" }]), 80, "TCP"), { ports: [9100, 9200], mapped: true });
  assert.deepEqual(servicePortFor(host([{ name: "metrics", containerPort: 9100, protocol: "UDP" }]), 80, "TCP"), { ports: [80], mapped: false });
});

test("policyToYAML — quotes YAML 1.1 boolean/null words, keeps real booleans", () => {
  const y = policyToYAML({ spec: { words: ["on", "Yes", "n", "OFF", "~", "null", "8080-tcp"], flag: true } });
  for (const w of ["on", "Yes", "n", "OFF", "~", "null"]) assert.ok(y.includes(`- "${w}"`), y);
  assert.ok(y.includes("- 8080-tcp"), y);
  assert.ok(y.includes("flag: true"), y);
});

// ---- Selector labels (issue #1494) -------------------------------------------

test("REVISION_LABEL_KEYS is the list the shared fixture pins", () => {
  const fixture = JSON.parse(fs.readFileSync(path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "../../../../test/fixtures/generators/networkpolicy/selector_labels.json",
  ), "utf8")) as { revision_label_keys: string[] };
  assert.deepEqual([...REVISION_LABEL_KEYS].sort(), fixture.revision_label_keys);
  assert.deepEqual(revisionKeysIn({ "job-name": "j", app: "x", "controller-uid": "u" }), ["controller-uid", "job-name"]);
});

test("usableWorkloadSelector — a map of strings, no per-revision key, carried by the pod, used whole", () => {
  const own = { app: "web", tier: "edge", "pod-template-hash": "abc" };
  const stored = { app: "web", tier: "edge" };
  assert.equal(usableWorkloadSelector(stored, own), stored);
  for (const bad of [
    undefined, null, {}, [], ["app"], "app=web", 7, true,
    // Never used in part: the entries that parse would select more pods.
    { app: "web", replicas: 3 }, { app: "web", x: null }, { app: { name: "web" } },
    // A ReplicaSet's own selector is no more stable than the pod's labels.
    { app: "web", "pod-template-hash": "abc" }, { "pod-template-hash": "abc" },
    // It does not select this pod, whatever the record says.
    { app: "web-debug" }, { app: "web", track: "stable" },
  ]) {
    assert.equal(usableWorkloadSelector(bad, own), null, JSON.stringify(bad));
  }
  // No labels on the record: nothing to check the selector against.
  for (const none of [undefined, null, {}]) assert.equal(usableWorkloadSelector(stored, none), null);
});

const labelled = { app: "web", tier: "edge", "pod-template-hash": "abc" };
const targetWith = (over: Partial<PodInfo>): PodInfo => ({ name: "web-abc-1", namespace: "prod", ip: "10.0.0.1", labels: labelled, ...over });

test("target: a usable stored selector is the selector; otherwise the pod's labels, untouched", async () => {
  for (const generate of [generateNetworkPolicy, generateCiliumPolicy]) {
    const selectorOf = async (pod: PodInfo): Promise<unknown> => {
      const spec = (await generate(pod, [], noResolve) as { spec: { podSelector?: { matchLabels: unknown }; endpointSelector?: { matchLabels: unknown } } }).spec;
      return (spec.podSelector ?? spec.endpointSelector)?.matchLabels;
    };
    const prefix = generate === generateCiliumPolicy ? "k8s:" : "";
    const expected = (labels: Record<string, string>) => Object.fromEntries(Object.entries(labels).map(([k, v]) => [prefix + k, v]));

    assert.deepEqual(await selectorOf(targetWith({ workloadSelectorLabels: { app: "web" } })), expected({ app: "web" }));
    for (const stored of [undefined, null, {}, ["app"], { app: 1 }, { app: "web", "pod-template-hash": "abc" }, { app: "web-debug" }]) {
      assert.deepEqual(await selectorOf(targetWith({ workloadSelectorLabels: stored })), expected(labelled), JSON.stringify(stored));
    }
  }
  // The standard generator hands back the pod's own label object, not a copy with anything removed.
  const policy = await generateNetworkPolicy(targetWith({}), [], noResolve) as { spec: { podSelector: { matchLabels: unknown } } };
  assert.equal(policy.spec.podSelector.matchLabels, labelled);
});

test("selector notes are off unless asked for: a bare generator call emits no header", async () => {
  for (const generate of [generateNetworkPolicyWithComments, generateCiliumPolicyWithComments]) {
    for (const pod of [targetWith({}), targetWith({ workloadSelectorLabels: { app: "web" } }), targetWith({ labels: {} })]) {
      assert.deepEqual((await generate(pod, [], noResolve)).comments.header, []);
      assert.equal((await generate(pod, [], noResolve, { selectorNotes: true })).comments.header.length, 3);
    }
  }
});

test("target notes: the workload is named when the broker knows it", async () => {
  const header = async (over: Partial<PodInfo>): Promise<string> =>
    (await generateNetworkPolicyWithComments(targetWith({ workloadSelectorLabels: { app: "web" }, ...over }), [], noResolve, { selectorNotes: true })).comments.header[0];
  assert.match(await header({}), /^prod\/web-abc-1 is selected by the selector of its workload, so this policy applies to every pod carrying those labels\.$/);
  assert.match(await header({ workload: "web" }), /selector of its workload web, so/);
  assert.match(await header({ workload: "web", workloadKind: "Deployment" }), /selector of its workload Deployment\/web, so/);
});

test("podIdentity — the peer's stored selector when usable, else its own labels, noted only when asked", () => {
  const record = { pod_name: "web-abc-1", pod_namespace: "prod", pod_obj: { metadata: { labels: labelled } } };
  assert.deepEqual(podIdentity({ ...record, workload_selector_labels: { app: "web" } }), { selector: { app: "web" }, namespace: "prod" });
  // The fallback identity is what it has always been.
  assert.deepEqual(podIdentity(record), { selector: labelled, namespace: "prod" });
  assert.deepEqual(podIdentity({ ...record, workload_selector_labels: { app: "web", "pod-template-hash": "abc" } }), { selector: labelled, namespace: "prod" });
  assert.equal(podIdentity(record)?.selector, labelled);
  // Labels known to change make the note a WARNING: the rule stops matching and observed traffic is denied.
  assert.deepEqual(podIdentity(record, { selectorNotes: true }), {
    selector: labelled, namespace: "prod",
    selectorNote: "WARNING: peer prod/web-abc-1 has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: pod-template-hash; the rule then stops matching and this traffic is denied",
  });
  // A stored selector the pod does not carry is not its selector.
  assert.deepEqual(podIdentity({ ...record, workload_selector_labels: { app: "web-debug" } }), { selector: labelled, namespace: "prod" });
  // A stored selector needs no note, and host-network still wins over any labels.
  assert.deepEqual(podIdentity({ ...record, workload_selector_labels: { app: "web" } }, { selectorNotes: true }), { selector: { app: "web" }, namespace: "prod" });
  assert.equal(podIdentity({ ...record, host_network: true, workload_selector_labels: { app: "web" } })?.hostNetwork, true);
  // No labels on the record: a stored selector cannot be checked against the pod, so the peer is
  // pinned by its IP, as it was before the stored selector was read.
  assert.equal(podIdentity({ pod_name: "x", pod_namespace: "prod", workload_selector_labels: { app: "web" } }), null);
  assert.equal(podIdentity({ pod_name: "bare", pod_namespace: "prod" }), null);
});

test("makePeerResolver hands its options to podIdentity", async () => {
  const pod = { pod_name: "web-abc-1", pod_namespace: "prod", pod_ip: "10.0.0.7", pod_obj: { metadata: { labels: { app: "web" } } } };
  const lookup = { serviceByIP: async () => null, podByIP: async () => pod, pods: async () => [pod] };
  assert.deepEqual(await makePeerResolver(lookup)("10.0.0.7", { peer: null, timeStamp: "" }), { selector: { app: "web" }, namespace: "prod" });
  const noted = await makePeerResolver(lookup, { selectorNotes: true })("10.0.0.7", { peer: null, timeStamp: "" });
  assert.equal(noted?.selectorNote, "peer prod/web-abc-1 has no usable workload selector and is selected by all of its own labels; the rule stops matching when any of them changes");
});
