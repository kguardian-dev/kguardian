import { describe, expect, test } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { PodInfo } from '../types';
import { peerSelectorLabels } from './peerResolution';
import {
  REVISION_LABEL_KEYS, peerSelectorComment, podSelector, policyAlertLines, revisionKeysIn, targetSelectorComments, usableWorkloadSelector,
} from './selectorLabels';

const labelled = { app: 'web', tier: 'edge', 'pod-template-hash': 'abc' };
// `stored` is whatever JSON the Broker holds, not necessarily a label map.
const pod = (labels: Record<string, string> | undefined, stored?: unknown) => ({
  workload_selector_labels: stored as PodInfo['workload_selector_labels'],
  pod_obj: labels ? { metadata: { labels } } : undefined,
});

describe('usableWorkloadSelector', () => {
  test('REVISION_LABEL_KEYS is the list the shared fixture pins', () => {
    const fixture = JSON.parse(fs.readFileSync(path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '../../../test/fixtures/generators/networkpolicy/selector_labels.json',
    ), 'utf8')) as { revision_label_keys: string[] };
    expect([...REVISION_LABEL_KEYS].sort()).toEqual(fixture.revision_label_keys);
    expect(revisionKeysIn({ 'job-name': 'j', app: 'x', 'controller-uid': 'u' })).toEqual(['controller-uid', 'job-name']);
  });

  test('a map of strings with no per-revision key that the pod carries, used whole', () => {
    const stored = { app: 'web', tier: 'edge' };
    expect(usableWorkloadSelector(stored, labelled)).toBe(stored);
  });

  test.each([
    undefined, null, {}, [], ['app'], 'app=web', 7, true,
    // Never used in part: the entries that parse would select more pods.
    { app: 'web', replicas: 3 }, { app: 'web', x: null }, { app: { name: 'web' } },
    // A ReplicaSet's own selector is no more stable than the pod's labels.
    { app: 'web', 'pod-template-hash': 'abc' }, { 'pod-template-hash': 'abc' },
    // It does not select this pod, whatever the record says.
    { app: 'web-debug' }, { app: 'web', track: 'stable' },
  ])('%j is not usable', (bad) => {
    expect(usableWorkloadSelector(bad, labelled)).toBeNull();
  });

  test('no labels on the record: nothing to check the selector against', () => {
    for (const none of [undefined, null, {}]) expect(usableWorkloadSelector({ app: 'web' }, none)).toBeNull();
  });
});

describe('podSelector', () => {
  test('a usable stored selector wins', () => {
    expect(podSelector(pod(labelled, { app: 'web' }))).toEqual({ labels: { app: 'web' }, source: 'workload' });
  });

  test.each([undefined, null, {}, ['app'], { app: 1 }, { app: 'web', 'pod-template-hash': 'abc' }, { app: 'web-debug' }])(
    "stored selector %j: the pod's own label object, with nothing taken out",
    (stored) => {
      const got = podSelector(pod(labelled, stored));
      expect(got.source).toBe('pod');
      expect(got.labels).toBe(labelled);
    },
  );

  test('neither a usable selector nor labels: none, never an empty selector', () => {
    expect(podSelector(pod(undefined))).toEqual({ labels: null, source: 'none' });
    expect(podSelector(pod({}, {}))).toEqual({ labels: null, source: 'none' });
    // A stored selector cannot be checked against a record with no labels.
    expect(podSelector(pod(undefined, { app: 'web' }))).toEqual({ labels: null, source: 'none' });
  });

  test('peerSelectorLabels follows the same rule', () => {
    const record = (stored: unknown) => ({ pod_name: 'a', pod_ip: '10.0.0.1', ...pod(labelled, stored) }) as PodInfo;
    expect(peerSelectorLabels(record({ app: 'web' }))).toEqual({ app: 'web' });
    expect(peerSelectorLabels(record(['app']))).toBe(labelled);
    expect(peerSelectorLabels(record({ app: 1 }))).toBe(labelled);
    expect(peerSelectorLabels(record({ app: 'web-debug' }))).toBe(labelled);
  });
});

describe('target comments', () => {
  const one = { pod_name: 'web-abc-1', pod_namespace: 'prod', pod_ip: '10.0.0.1' } as PodInfo;
  const node = (primary: PodInfo, members: PodInfo[] = [primary]) => ({ pod: primary, pods: members });
  const named = (name: string) => ({ ...one, pod_name: name });

  test('a stored selector: names the workload whose selector it is, and the pods the rules came from', () => {
    const sel = podSelector(pod(labelled, { app: 'web' }));
    expect(targetSelectorComments(node({ ...one, workload_kind: 'Deployment', workload_name: 'web' }), sel)).toEqual([
      'This policy selects by the selector of workload Deployment/web and applies to every pod carrying those labels.',
      'Its rules come from the traffic observed on 1 live pod: web-abc-1.',
      'A pod that carries those labels and was not observed is restricted to the same rules.',
    ]);
    expect(targetSelectorComments(node({ ...one, workload_name: 'web' }), sel)[0]).toContain('the selector of workload web and applies');
    expect(targetSelectorComments(node(one), sel)[0]).toBe('This policy selects by a stored workload selector and applies to every pod carrying those labels.');
  });

  test('a node of several pods: how many, which, and never "this one pod"', () => {
    const sel = podSelector(pod(labelled, { app: 'web' }));
    const two = targetSelectorComments(node(named('web-a'), [named('web-a'), named('web-b')]), sel);
    expect(two[1]).toBe('Its rules come from the traffic observed on 2 live pods: web-a, web-b.');
    const five = targetSelectorComments(node(named('w1'), ['w1', 'w2', 'w3', 'w4', 'w5'].map(named)), sel);
    expect(five[1]).toBe('Its rules come from the traffic observed on 5 live pods: w1, w2, w3 and 2 more.');
    expect([...two, ...five].join('\n')).not.toMatch(/this one pod|Generate and apply/);
    // A node whose `pods` is empty is its primary pod alone.
    expect(targetSelectorComments(node(one, []), sel)[1]).toBe('Its rules come from the traffic observed on 1 live pod: web-abc-1.');
  });

  test("the pod's own labels: a WARNING that names the known per-revision keys among them", () => {
    expect(targetSelectorComments(node(one), podSelector(pod(labelled)))).toEqual([
      'WARNING: prod/web-abc-1 has no usable workload selector, so this policy selects it by all of its own labels',
      'and stops matching when any of them changes. These change with every rollout, run or pod: pod-template-hash.',
      'Edit the selector down to labels that are stable and select only this workload before applying.',
    ]);
    // No known key is still a warning: a role or version label changes too.
    expect(targetSelectorComments(node(one), podSelector(pod({ 'cnpg.io/instanceRole': 'primary' })))[1])
      .toBe('and stops matching when any of them changes (a version, chart or role label, for example).');
    // With several pods the selector is still the first one's labels, and the block says the rules are not.
    expect(targetSelectorComments(node(named('web-a'), [named('web-a'), named('web-b')]), podSelector(pod(labelled)))[3])
      .toBe('Its rules come from the traffic observed on 2 live pods: web-a, web-b, not on this pod alone.');
  });

  test('no labels at all: the guess is called a guess', () => {
    expect(targetSelectorComments(node(one), podSelector(pod(undefined)))).toEqual([
      'WARNING: prod/web-abc-1 has no labels and no usable workload selector, so the selector below is a guess',
      '(app: web-abc-1) that most likely matches no pod. Label the pod template and generate again.',
    ]);
  });

  test('a namespace the record does not carry is written as default, as elsewhere in the generators', () => {
    expect(targetSelectorComments(node({ ...one, pod_namespace: null }), podSelector(pod(labelled)))[0]).toContain('WARNING: default/web-abc-1 has');
  });
});

describe('peer comments', () => {
  test('labels known to change are a WARNING: the rule stops matching and observed traffic is denied', () => {
    expect(peerSelectorComment('prod', 'web-abc-1', labelled))
      .toBe('WARNING: peer prod/web-abc-1 has no usable workload selector and is selected by all of its own labels. These change with every rollout, run or pod: pod-template-hash; the rule then stops matching and this traffic is denied');
  });

  test('labels with no known per-revision key are a plain note', () => {
    expect(peerSelectorComment('prod', 'pg-1', { 'cnpg.io/instanceRole': 'primary' }))
      .toBe('peer prod/pg-1 has no usable workload selector and is selected by all of its own labels; the rule stops matching when any of them changes');
  });

  test('the guess for a peer with no labels is a WARNING: it matches no pod now', () => {
    expect(peerSelectorComment('prod', 'web-abc-1', null))
      .toBe('WARNING: peer prod/web-abc-1 has no labels and no usable workload selector; app: web-abc-1 is a guess that most likely matches no pod, so this traffic is denied');
  });
});

describe('policyAlertLines', () => {
  const NOTE = ['This policy selects by a stored workload selector and applies to every pod carrying those labels.'];
  const WARN = ['WARNING: prod/x has no usable workload selector, so this policy selects it by all of its own labels', 'and stops matching when any of them changes.'];

  test('a leading block is raised only when it warns, and then whole', () => {
    expect(policyAlertLines(undefined, [])).toEqual([]);
    expect(policyAlertLines(NOTE, [])).toEqual([]);
    expect(policyAlertLines(WARN, [])).toEqual(WARN);
  });

  test('a WARNING above a rule is raised; a plain rule comment is not', () => {
    const rules = [
      { comments: ['WARNING: peer prod/a has no usable workload selector …'] },
      { comments: ['peer prod/b has no usable workload selector …', 'host-network peer mon/ne on node n1 — podSelector cannot match host traffic'] },
      {},
      { comments: ['WARNING: peer prod/a has no usable workload selector …'] },
    ];
    // Once each, after the leading block; the note that does not warn stays out.
    expect(policyAlertLines(NOTE, rules)).toEqual(['WARNING: peer prod/a has no usable workload selector …']);
    expect(policyAlertLines(WARN, rules)).toEqual([...WARN, 'WARNING: peer prod/a has no usable workload selector …']);
  });
});
