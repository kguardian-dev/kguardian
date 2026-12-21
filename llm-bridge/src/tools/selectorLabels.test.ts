import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";
import { parse } from "yaml";
import { executeInProcessTool } from "./execute.js";
import { resetClusterCniCache } from "./backendClient.js";

// Selector labels (issue #1494), assistant side. Every case in the shared
// selector_labels.json is run through generate_network_policy against a stub
// broker: with the case pod as the policy's target, and as an ingress peer of
// a fixed target. The selector and the comment lines must be the fixture's;
// the advisor and the frontend run the same cases.

const here = path.dirname(fileURLToPath(import.meta.url));
const fixturePath = path.resolve(here, "../../../test/fixtures/generators/networkpolicy/selector_labels.json");

type Labels = Record<string, string>;
interface PodRecord { pod_name: string; pod_namespace: string; pod_ip: string; pod_obj?: { metadata?: { labels?: Labels } } }
interface Case {
  name: string;
  kind: "workload_selector" | "pod_labels" | "no_labels" | "unusable_selector";
  pod: PodRecord;
  selector: Labels;
  target_comments: string[];
  // null: the peer is not selected by labels (it is pinned by its IP).
  peer_selector: Labels | null;
  peer_comments: string[];
}
const fixture = JSON.parse(fs.readFileSync(fixturePath, "utf8")) as {
  target_scenario: { egress_ip: string; egress_port: string; time_stamp: string };
  peer_scenario: {
    ingress_port: string; time_stamp: string; stored_row_ip: string; stored_cases: string[];
    target: PodRecord; target_comments: string[];
  };
  cases: Case[];
};
// The selector is the pod's own labels: the path that must emit exactly what
// it emitted before the stored selector was honoured.
const fallbackCases = fixture.cases.filter((c) => c.kind !== "workload_selector");

let server: http.Server;
let routes: Record<string, unknown> = {};

before(async () => {
  server = http.createServer((req, res) => {
    const body = routes[(req.url || "").split("?")[0]];
    if (body === undefined) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  process.env.BROKER_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(async () => { await new Promise<void>((r) => server.close(() => r())); });

beforeEach(() => { resetClusterCniCache(); });

const commentLines = (text: string): string[] =>
  text.split("\n").map((l) => l.trim()).filter((l) => l.startsWith("#"));

const k8sPrefixed = (labels: Labels): Labels =>
  Object.fromEntries(Object.entries(labels).map(([k, v]) => [`k8s:${k}`, v]));

const KINDS = ["kubernetes", "cilium"] as const;
type Kind = (typeof KINDS)[number];

interface Parsed {
  metadata: { name: string };
  spec: {
    podSelector?: { matchLabels?: Labels };
    endpointSelector?: { matchLabels?: Labels };
    ingress?: { from?: { podSelector?: { matchLabels?: Labels } }[]; fromEndpoints?: { matchLabels?: Labels }[] }[];
  };
}

async function generate(podName: string, kind: Kind): Promise<{ text: string; policy: Parsed }> {
  const res = await executeInProcessTool("generate_network_policy", { pod_name: podName, policy_type: kind });
  assert.equal(res.isError, false, res.text);
  return { text: res.text, policy: parse(res.text) as Parsed };
}

function serve(target: PodRecord, rows: Record<string, unknown>[], others: PodRecord[] = []): void {
  routes = {
    [`/pod/traffic/${target.pod_name}`]: rows.map((r) => ({ pod_name: target.pod_name, pod_namespace: target.pod_namespace, pod_ip: target.pod_ip, ...r })),
    [`/pod/ip/${target.pod_ip}`]: target,
    "/pod/info": [target, ...others],
    ...Object.fromEntries(others.map((o) => [`/pod/ip/${o.pod_ip}`, o])),
  };
}

const want = (labels: Labels, kind: Kind): Labels => (kind === "cilium" ? k8sPrefixed(labels) : labels);

const targetSelector = (policy: Parsed, kind: Kind): Labels | undefined =>
  (kind === "cilium" ? policy.spec.endpointSelector?.matchLabels : policy.spec.podSelector?.matchLabels);

/** The first ingress rule's peer selector; null when it is not selected by labels. */
const peerSelector = (policy: Parsed, kind: Kind): Labels | null => {
  const rule = policy.spec.ingress?.[0];
  return (kind === "cilium" ? rule?.fromEndpoints?.[0]?.matchLabels : rule?.from?.[0]?.podSelector?.matchLabels) ?? null;
};

// With one egress row to an external address, and with self-traffic only,
// which leaves no rule and takes the deny-all path.
function targetRows(c: Case): Record<string, Record<string, unknown>[]> {
  const { egress_ip, egress_port, time_stamp } = fixture.target_scenario;
  return {
    "with traffic": [{ traffic_type: "EGRESS", traffic_in_out_ip: egress_ip, traffic_in_out_port: egress_port, ip_protocol: "TCP", time_stamp }],
    "deny all": [{ traffic_type: "EGRESS", traffic_in_out_ip: c.pod.pod_ip, traffic_in_out_port: "80", ip_protocol: "TCP" }],
  };
}

function peerRow(ip: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  const { ingress_port, time_stamp } = fixture.peer_scenario;
  return { traffic_type: "INGRESS", pod_port: ingress_port, traffic_in_out_ip: ip, traffic_in_out_port: "40000", ip_protocol: "TCP", time_stamp, ...extra };
}

for (const c of fixture.cases) {
  for (const kind of KINDS) {
    for (const [label, rows] of Object.entries(targetRows(c))) {
      test(`${c.name}: ${kind} target, ${label}`, async () => {
        serve(c.pod, rows);
        const { text, policy } = await generate(c.pod.pod_name, kind);
        assert.deepEqual(targetSelector(policy, kind), want(c.selector, kind));
        assert.deepEqual(commentLines(text), c.target_comments);
        // The name is still derived from the pod name: renaming would orphan
        // policies already applied.
        const suffix = `${kind === "cilium" ? "cilium" : "standard"}-policy${label === "deny all" ? "-deny-all" : ""}`;
        assert.equal(policy.metadata.name, `${c.pod.pod_name}-${suffix}`);
      });
    }

    test(`${c.name}: ${kind} peer`, async () => {
      const { target, target_comments } = fixture.peer_scenario;
      serve(target, [peerRow(c.pod.pod_ip)], [c.pod]);
      const { text, policy } = await generate(target.pod_name, kind);
      assert.deepEqual(peerSelector(policy, kind), c.peer_selector && want(c.peer_selector, kind));
      assert.deepEqual(commentLines(text), [...target_comments, ...c.peer_comments]);
    });

    if (fixture.peer_scenario.stored_cases.includes(c.name)) {
      // The identity the broker stored on the row at ingest, from an address
      // no pod record holds: only the stored identity resolves.
      test(`${c.name}: ${kind} peer by stored identity`, async () => {
        const { target, target_comments, stored_row_ip } = fixture.peer_scenario;
        serve(target, [peerRow(stored_row_ip, { peer_kind: "pod", peer_namespace: c.pod.pod_namespace, peer_name: c.pod.pod_name })], [c.pod]);
        delete routes[`/pod/ip/${c.pod.pod_ip}`];
        const { text, policy } = await generate(target.pod_name, kind);
        assert.deepEqual(peerSelector(policy, kind), c.peer_selector && want(c.peer_selector, kind));
        assert.deepEqual(commentLines(text), [...target_comments, ...c.peer_comments]);
      });
    }
  }
}

// Wherever the selector is built from the pod's own labels it is exactly
// those labels: nothing is taken out, nothing is added, so the selector
// matches no more pods than it did before the stored selector was honoured.
// These tests pass against the generator as it was on main, which is the
// proof that the fallback output is unchanged.
for (const c of fallbackCases) {
  for (const kind of KINDS) {
    test(`${c.name}: ${kind} fallback selector is the pod's own labels, as before`, async () => {
      const own = c.pod.pod_obj?.metadata?.labels ?? {};
      for (const rows of Object.values(targetRows(c))) {
        serve(c.pod, rows);
        assert.deepEqual(targetSelector((await generate(c.pod.pod_name, kind)).policy, kind), want(own, kind));
      }
      const { target } = fixture.peer_scenario;
      serve(target, [peerRow(c.pod.pod_ip)], [c.pod]);
      // A peer with no labels is pinned by its IP, never selected.
      assert.deepEqual(
        peerSelector((await generate(target.pod_name, kind)).policy, kind),
        Object.keys(own).length > 0 ? want(own, kind) : null,
      );
    });
  }
}
