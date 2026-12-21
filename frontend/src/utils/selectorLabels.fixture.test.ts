import { describe, expect, test, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import type { PodInfo, PodNodeData } from '../types';

// Selector labels (issue #1494), UI side. Every case in the shared
// selector_labels.json is generated per policy kind the way the editor does
// (with the selector notes on): with the case pod as the policy's target, and
// as an ingress peer of a fixed target. The selector and the comment lines
// must be the fixture's; the advisor and llm-bridge run the same cases.
//
// Where the UI differs the case carries a `frontend` block: a pod with no
// labels has always got an `app: <pod name>` guess here, not an empty
// selector, and a policy on a stored selector says what the UI built its
// rules from (every live pod of the node), not what the CLI did.

type Labels = Record<string, string>;
interface Expected {
  selector: Labels;
  target_comments: string[];
  /** null: the peer is not selected by labels (it is pinned by its IP). */
  peer_selector: Labels | null;
  peer_comments: string[];
}
interface Case extends Expected {
  name: string;
  kind: 'workload_selector' | 'pod_labels' | 'no_labels' | 'unusable_selector';
  pod: PodInfo;
  frontend?: Partial<Expected>;
}
const fixture = JSON.parse(fs.readFileSync(path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../test/fixtures/generators/networkpolicy/selector_labels.json',
), 'utf8')) as {
  target_scenario: { egress_ip: string; egress_port: string; time_stamp: string };
  peer_scenario: {
    ingress_port: string; time_stamp: string; stored_row_ip: string; stored_cases: string[];
    target: PodInfo; target_comments: string[]; frontend: { target_comments: string[] };
  };
  cases: Case[];
};
const expected = (c: Case): Expected => ({ ...c, ...c.frontend });
/** The header of the peer scenario's own target, above any peer comment. */
const peerTargetComments = fixture.peer_scenario.frontend.target_comments;

// --- broker stand-in ------------------------------------------------------

let pods: PodInfo[] = [];
// The listing and the by-name read can be made to fail while by-IP answers.
let onlyByIp = false;

vi.mock('../services/api', () => ({
  apiClient: {
    getServiceByIP: vi.fn(async () => null),
    getAllPods: vi.fn(async () => {
      if (onlyByIp) throw new Error('listing unavailable');
      return pods;
    }),
    getPodDetailsByIP: vi.fn(async (ip: string) => pods.find((p) => p.pod_ip === ip) ?? null),
    getPodDetailsByName: vi.fn(async (name: string) => (onlyByIp ? null : pods.find((p) => p.pod_name === name) ?? null)),
  },
}));

import { generateNetworkPolicy, policyToYAML } from './networkPolicyGenerator';
import { generateCiliumNetworkPolicy, ciliumPolicyToYAML } from './ciliumPolicyGenerator';

const node = (pod: PodInfo, traffic: unknown[]): PodNodeData =>
  ({ id: pod.pod_name, label: pod.pod_name, pod, pods: [pod], traffic, isExpanded: false }) as PodNodeData;

const commentLines = (yaml: string) => yaml.split('\n').map((l) => l.trim()).filter((l) => l.startsWith('#'));

/** The frontend writes Cilium label keys bare; the fixture's are bare too. */
const unprefix = (labels: Labels | undefined) =>
  labels && Object.fromEntries(Object.entries(labels).map(([k, v]) => [k.replace(/^k8s:/, ''), v]));

interface Doc {
  spec: {
    podSelector?: { matchLabels?: Labels };
    endpointSelector?: { matchLabels?: Labels };
    ingress?: { from?: { podSelector?: { matchLabels?: Labels } }[]; fromEndpoints?: { matchLabels?: Labels }[] }[];
  };
}

const KINDS = ['standard', 'cilium'] as const;
type Kind = (typeof KINDS)[number];

// The editor's calls: both generators with the selector notes on.
const NOTES = { selectorNotes: true };
const generate: Record<Kind, (n: PodNodeData) => Promise<string>> = {
  standard: async (n) => policyToYAML(await generateNetworkPolicy(n, {}, NOTES)),
  cilium: async (n) => ciliumPolicyToYAML(await generateCiliumNetworkPolicy(n, {}, NOTES)),
};

const targetSelector = (yaml: string, kind: Kind): Labels | undefined => {
  const doc = parse(yaml) as Doc;
  return kind === 'cilium' ? unprefix(doc.spec.endpointSelector?.matchLabels) : doc.spec.podSelector?.matchLabels;
};
/** The first ingress rule's peer selector; null when it is not selected by labels. */
const peerSelector = (yaml: string, kind: Kind): Labels | null => {
  const rule = (parse(yaml) as Doc).spec.ingress?.[0];
  return (kind === 'cilium' ? unprefix(rule?.fromEndpoints?.[0]?.matchLabels) : rule?.from?.[0]?.podSelector?.matchLabels) ?? null;
};

// With one egress row to an external address, and with nothing observed.
const targetTraffic = (): Record<string, unknown[]> => {
  const { egress_ip, egress_port, time_stamp } = fixture.target_scenario;
  return {
    'with traffic': [{ traffic_type: 'EGRESS', traffic_in_out_ip: egress_ip, traffic_in_out_port: egress_port, ip_protocol: 'TCP', time_stamp }],
    'nothing observed': [],
  };
};
const peerRow = (ip: string, extra: Record<string, unknown> = {}) => {
  const { ingress_port, time_stamp } = fixture.peer_scenario;
  return { traffic_type: 'INGRESS', pod_port: ingress_port, traffic_in_out_ip: ip, traffic_in_out_port: '40000', ip_protocol: 'TCP', time_stamp, ...extra };
};
const asPeer = async (c: Case, kind: Kind, row: unknown): Promise<string> => {
  pods = [fixture.peer_scenario.target, c.pod];
  return generate[kind](node(fixture.peer_scenario.target, [row]));
};

describe.each(fixture.cases)('selector labels: $name', (c) => {
  const want = expected(c);

  describe.each(KINDS)('%s', (kind) => {
    test.each(Object.entries(targetTraffic()))('target, %s', async (_, traffic) => {
      pods = [c.pod];
      const yaml = await generate[kind](node(c.pod, traffic));
      expect(targetSelector(yaml, kind)).toEqual(want.selector);
      expect(commentLines(yaml)).toEqual(want.target_comments);
    });

    test('peer', async () => {
      const yaml = await asPeer(c, kind, peerRow(c.pod.pod_ip));
      expect(peerSelector(yaml, kind)).toEqual(want.peer_selector);
      expect(commentLines(yaml)).toEqual([...peerTargetComments, ...want.peer_comments]);
    });

    // The identity the Broker stored on the row at ingest, from an address
    // no pod record holds: only the stored identity resolves.
    if (fixture.peer_scenario.stored_cases.includes(c.name)) {
      test('peer by stored identity', async () => {
        const row = peerRow(fixture.peer_scenario.stored_row_ip, { peer_kind: 'pod', peer_namespace: c.pod.pod_namespace, peer_name: c.pod.pod_name });
        const yaml = await asPeer(c, kind, row);
        expect(peerSelector(yaml, kind)).toEqual(want.peer_selector);
        expect(commentLines(yaml)).toEqual([...peerTargetComments, ...want.peer_comments]);
      });
    }
  });
});

// Wherever the selector is built from the pod's own labels it is exactly
// those labels (or, for a pod with none, the `app: <pod name>` guess the UI
// has always made): nothing is taken out, nothing is added, so the selector
// matches no more pods than it did before. These tests pass against the
// generators as they were on main, which is the proof that the fallback
// output is unchanged.
describe.each(fixture.cases.filter((c) => c.kind === 'pod_labels' || c.kind === 'no_labels'))(
  "fallback selector is the pod's own labels, as before: $name",
  (c) => {
    const own = c.pod.pod_obj?.metadata?.labels ?? { app: c.pod.pod_name };

    test.each(KINDS)('%s', async (kind) => {
      for (const traffic of Object.values(targetTraffic())) {
        pods = [c.pod];
        expect(targetSelector(await generate[kind](node(c.pod, traffic)), kind)).toEqual(own);
      }
      expect(peerSelector(await asPeer(c, kind, peerRow(c.pod.pod_ip)), kind)).toEqual(own);
    });
  },
);

// A stored selector that is not a map of strings, that names a per-revision
// key, or that the pod's own labels do not contain used to be emitted as it
// was: an array rendered as `"0": app`, a number value threw in the YAML
// writer, and a selector that did not select the pod was presented as its
// own. The pod's own labels are used instead (the `app: <pod name>` guess
// when the record holds none to check the selector against).
describe.each(fixture.cases.filter((c) => c.kind === 'unusable_selector'))('an unusable stored selector is not used: $name', (c) => {
  test.each(KINDS)('%s', async (kind) => {
    const own = c.pod.pod_obj?.metadata?.labels ?? { app: c.pod.pod_name };
    pods = [c.pod];
    expect(targetSelector(await generate[kind](node(c.pod, [])), kind)).toEqual(own);
    expect(peerSelector(await asPeer(c, kind, peerRow(c.pod.pod_ip)), kind)).toEqual(own);
  });
});

// A node in the UI is every live pod that shares an identity, and its
// traffic is theirs merged (hooks/usePodData). The header has to say that:
// the rule below was observed on the second pod only.
describe('a node of several live pods', () => {
  const replica = (suffix: string, ip: string, extra: Partial<PodInfo> = {}): PodInfo => ({
    pod_name: `web-7d9f8b6c5-${suffix}`, pod_namespace: 'shop', pod_ip: ip, node_name: 'worker-1', is_dead: false,
    time_stamp: '2026-09-03T00:00:00', started_at: '2026-09-01T00:00:00', pod_identity: 'web',
    workload_kind: 'Deployment', workload_name: 'web', workload_selector_labels: { app: 'web' },
    pod_obj: { metadata: { labels: { app: 'web', 'pod-template-hash': '7d9f8b6c5' } } }, ...extra,
  });
  const group = (members: PodInfo[]): PodNodeData => ({
    id: 'shop-web', label: 'web', pod: members[0], pods: members, isExpanded: false,
    // Merged as usePodData merges it: the one row is the second pod's.
    traffic: [{ pod_name: members[1].pod_name, pod_ip: members[1].pod_ip, traffic_type: 'EGRESS', traffic_in_out_ip: '198.51.100.7', traffic_in_out_port: '5432', ip_protocol: 'TCP', time_stamp: '2026-09-03T10:00:00' }],
  }) as PodNodeData;

  test.each(KINDS)('%s: a stored selector, and the rules are said to come from both pods', async (kind) => {
    const members = [replica('aaaaa', '10.0.1.31'), replica('bbbbb', '10.0.1.32')];
    pods = members;
    const yaml = await generate[kind](group(members));
    expect(targetSelector(yaml, kind)).toEqual({ app: 'web' });
    expect(yaml).toContain('198.51.100.7/32');
    expect(commentLines(yaml)).toEqual([
      '# This policy selects by the selector of workload Deployment/web and applies to every pod carrying those labels.',
      '# Its rules come from the traffic observed on 2 live pods: web-7d9f8b6c5-aaaaa, web-7d9f8b6c5-bbbbb.',
      '# A pod that carries those labels and was not observed is restricted to the same rules.',
    ]);
    // Nothing the UI did not do, and nothing it cannot do.
    expect(yaml).not.toContain('this one pod');
    expect(yaml).not.toMatch(/Generate and apply/);
  });

  test('more pods than the note spells out are counted', async () => {
    const members = ['aaaaa', 'bbbbb', 'ccccc', 'ddddd', 'eeeee'].map((s, i) => replica(s, `10.0.1.${40 + i}`));
    pods = members;
    expect(commentLines(await generate.standard(group(members)))[1])
      .toBe('# Its rules come from the traffic observed on 5 live pods: web-7d9f8b6c5-aaaaa, web-7d9f8b6c5-bbbbb, web-7d9f8b6c5-ccccc and 2 more.');
  });

  test.each(KINDS)("%s: the first pod's own labels, and the WARNING says the rules are not that pod's alone", async (kind) => {
    const members = [replica('aaaaa', '10.0.1.31', { workload_selector_labels: null }), replica('bbbbb', '10.0.1.32', { workload_selector_labels: null })];
    pods = members;
    const yaml = await generate[kind](group(members));
    expect(targetSelector(yaml, kind)).toEqual({ app: 'web', 'pod-template-hash': '7d9f8b6c5' });
    expect(commentLines(yaml)).toEqual([
      '# WARNING: shop/web-7d9f8b6c5-aaaaa has no usable workload selector, so this policy selects it by all of its own labels',
      '# and stops matching when any of them changes. These change with every rollout, run or pod: pod-template-hash.',
      '# Edit the selector down to labels that are stable and select only this workload before applying.',
      '# Its rules come from the traffic observed on 2 live pods: web-7d9f8b6c5-aaaaa, web-7d9f8b6c5-bbbbb, not on this pod alone.',
    ]);
  });
});

// The listing and the by-name read fail; the by-IP read answers. The peer's
// labels then come from the identity, which says whether they are the pod's
// own. A stored selector is not announced as the pod's own labels.
describe('a peer read by IP only', () => {
  const peerNotes = (yaml: string) => commentLines(yaml).filter((l) => l.includes('peer '));

  test.each(KINDS)('%s', async (kind) => {
    const stored = fixture.cases.find((c) => c.name === 'deployment_stored_selector')!;
    const own = fixture.cases.find((c) => c.name === 'argo_rollout')!;
    onlyByIp = true;
    try {
      const yaml = await asPeer(stored, kind, peerRow(stored.pod.pod_ip));
      expect(peerSelector(yaml, kind)).toEqual(stored.peer_selector);
      expect(peerNotes(yaml)).toEqual([]);

      const warned = await asPeer(own, kind, peerRow(own.pod.pod_ip));
      expect(peerSelector(warned, kind)).toEqual(own.peer_selector);
      expect(peerNotes(warned)).toEqual(own.peer_comments);
    } finally {
      onlyByIp = false;
    }
  });
});

// A bare generator call says nothing about its selectors: that is the output
// the goldens shared with the Broker pin.
test('selector notes are off unless asked for', async () => {
  for (const c of fixture.cases) {
    pods = [c.pod];
    expect(commentLines(policyToYAML(await generateNetworkPolicy(node(c.pod, []))))).toEqual([]);
    expect(commentLines(ciliumPolicyToYAML(await generateCiliumNetworkPolicy(node(c.pod, []))))).toEqual([]);
  }
});
