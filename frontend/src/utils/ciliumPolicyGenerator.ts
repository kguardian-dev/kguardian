import type { NetworkTraffic, PodInfo, PodNodeData } from '../types';
import {
  CILIUM_NAMESPACE_LABEL,
  type CiliumNetworkPolicy,
  type CiliumIngressRule,
  type CiliumEgressRule,
  type EndpointSelector,
  type PortProtocol,
  type CiliumPortRule,
} from '../types/ciliumPolicy';
import { apiClient } from '../services/api';
import { createRowIdentityResolver, type IdentitySources, type TrafficIdentity } from './trafficIdentity';
import { observedPort, observedProtocol, quoteYamlValue } from './networkPolicyGenerator';
import { isValidCidr, peerCIDR } from './ipCidr';
import { collapseToServiceIdentity, identityKey, newerRow, selectorlessServiceComment, unattributedPeerComment } from './peerComments';
import { mapServicePort, servicePortsByRow, unmappedServicePortComments } from './serviceTargetPort';
import { specNodeName } from './hostNetwork';
import {
  HOST_NETWORK_ENTITIES,
  hostNetworkPeerComment,
  hostNetworkServiceBackends,
  hostNetworkServiceComment,
  hostNetworkTargetName,
  hostNetworkTargetWarning,
  isHostNetworkTarget,
  yamlComments,
} from './hostNetwork';
import { peerSelectorComment, podSelector, targetSelectorComments, type PolicyNoteOptions } from './selectorLabels';

interface PeerInfo {
  ip: string;
  identity: TrafficIdentity;
}

/** Cilium's entity for the API server's endpoints, which no selector and no
 *  CIDR on the `default/kubernetes` ClusterIP can reach. */
export const KUBE_APISERVER_ENTITY = 'kube-apiserver';

/** The Service the API server registers itself under, in every cluster. */
export function isKubeApiserverService(namespace: string, name: string): boolean {
  return namespace === 'default' && name === 'kubernetes';
}

/** `sources`: listings the caller already holds; `options`: the selector
 *  notes. See generateNetworkPolicy for both. */
export async function generateCiliumNetworkPolicy(
  pod: PodNodeData,
  sources: IdentitySources = {},
  options: PolicyNoteOptions = {},
): Promise<CiliumNetworkPolicy> {
  // `unmapped`: observed Service ports spec.ports could not map (see the standard generator).
  const ingressMap = new Map<string, { peer: PeerInfo; ports: Set<string>; unmapped?: Set<string> }>();
  const egressMap = new Map<string, { peer: PeerInfo; ports: Set<string>; unmapped?: Set<string> }>();

  // Per-ROW identities — see the sibling comment in networkPolicyGenerator:
  // stored `peer_*` first, then the guarded by-IP fallback.
  const resolver = await createRowIdentityResolver(sources);
  const rows: NetworkTraffic[] = pod.traffic ?? [];
  const identities = await Promise.all(rows.map((t) => resolver.resolve(t)));
  const rowIdentity = new Map<NetworkTraffic, TrafficIdentity>();
  rows.forEach((t, i) => rowIdentity.set(t, identities[i]));

  // Service peers were observed on the Service port; map it to the backend
  // targetPort. Before the collapse — see the standard generator.
  const svcPorts = await servicePortsByRow(rows, rowIdentity, resolver, sources);

  // Deduplicate: a pod peer selected by a Service peer also present is
  // redirected to the Service identity.
  collapseToServiceIdentity(rowIdentity);

  // Process traffic rules
  rows.forEach((traffic) => {
    const protocol = observedProtocol(traffic.ip_protocol);
    const remoteIP = traffic.traffic_in_out_ip;

    if (!remoteIP) return;

    const identity = rowIdentity.get(traffic) || { isExternal: true };
    const trafficType = traffic.traffic_type?.toLowerCase();

    let key: string;
    if (identity.svcName) {
      key = `svc-${identity.svcNamespace || 'default'}-${identity.svcName}`;
    } else if (identity.podName) {
      key = `pod-${identity.podNamespace || 'default'}-${identity.podName}`;
    } else if (identity.unattributed) {
      key = `unattributed-${remoteIP}`;
    } else {
      key = `ip-${remoteIP}`;
    }

    const map = trafficType === 'ingress' ? ingressMap : trafficType === 'egress' ? egressMap : null;
    if (!map) return;
    const observed = observedPort(trafficType === 'ingress' ? traffic.pod_port : traffic.traffic_in_out_port);
    // No usable port: skip the row, as the standard generator and the advisor do.
    if (observed === null) return;
    const rowSvcPorts = svcPorts.get(traffic);
    const mapped = rowSvcPorts ? mapServicePort(rowSvcPorts, observed, protocol) : { ports: [observed], mapped: true };

    let entry = map.get(key);
    if (!entry) {
      entry = { peer: { ip: remoteIP, identity }, ports: new Set() };
      map.set(key, entry);
    }
    for (const port of mapped.ports) entry.ports.add(`${protocol}:${port}`);
    if (!mapped.mapped) (entry.unmapped ??= new Set()).add(`${protocol}:${observed}`);
    // The group's comment quotes the NEWEST unattributed flow.
    if (identity.unattributed && entry.peer.identity.unattributed && newerRow(identity.unattributed.at, entry.peer.identity.unattributed.at)) {
      entry.peer = { ip: remoteIP, identity };
    }
  });

  // What the by-name pod lookup tells us about a peer: selector labels plus
  // the host-network facts (see hostNetwork.ts).
  interface PeerPodFacts {
    labels: Record<string, string> | null;
    // `labels` are the pod's own, not its workload's stored selector.
    ownLabels?: boolean;
    hostNetwork: boolean | undefined;
    nodeName?: string;
    workloadName?: string;
    namespace?: string;
  }

  // One pod listing per generation, fetched lazily and only when a Service
  // peer needs its backends inspected. null = listing failed (unknown).
  let allPods: Promise<readonly PodInfo[] | null> | undefined;
  const listPods = (): Promise<readonly PodInfo[] | null> => {
    if (resolver.pods) return Promise.resolve(resolver.pods);
    if (!allPods) {
      allPods = (async () => {
        try {
          const pods = await apiClient.getAllPods();
          return Array.isArray(pods) ? pods : null;
        } catch {
          return null;
        }
      })();
    }
    return allPods;
  };

  const getPeerPodFacts = async (podName: string): Promise<PeerPodFacts> => {
    const facts: PeerPodFacts = { labels: null, hostNetwork: undefined };
    try {
      // The listing keys pods by name exactly as `/pod/name/{name}` does.
      const podInfo = resolver.index?.podsByName.get(podName) ?? (await apiClient.getPodDetailsByName(podName));
      if (!podInfo) return facts;
      // The workload's stored selector when usable, else the pod's own labels
      // as they are (utils/selectorLabels).
      const selector = podSelector(podInfo);
      facts.labels = selector.labels;
      facts.ownLabels = selector.source === 'pod';
      // null/absent host_network (old broker) stays undefined ⇒ legacy rendering.
      if (typeof podInfo.host_network === 'boolean') facts.hostNetwork = podInfo.host_network;
      facts.nodeName = podInfo.node_name || specNodeName(podInfo) || undefined;
      facts.workloadName = podInfo.workload_name || undefined;
      facts.namespace = podInfo.pod_namespace || undefined;
    } catch {
      // If we can't fetch the pod, fall back to name-derived labels
    }
    return facts;
  };

  // A resolved Cilium peer: exactly one of selector / cidr / entities is set.
  // `entities` marks a host-network peer — its traffic carries the node's
  // identity, which no endpointSelector matches. `host` covers a peer on the
  // local node and `remote-node` one on any other node; we cannot tell which
  // from the observed IP, so both are emitted.
  interface ResolvedPeer {
    selector?: EndpointSelector;
    cidr?: string;
    entities?: string[];
    hostNetworkComment?: string;
    // Any other explanatory comment (unattributed peer, gone stored peer).
    comment?: string;
  }

  // Cilium scopes an endpoint selector to the POLICY's namespace unless the
  // selector names one, so a cross-namespace peer must carry the namespace
  // label or it matches nothing (the standard generator's namespaceSelector
  // equivalent). Same-namespace and unknown-namespace peers are unchanged.
  const withPeerNamespace = (labels: Record<string, string>, peerNamespace: string | undefined): Record<string, string> => {
    if (!peerNamespace) {
      // Unknown namespace: emit the bare selector (scoped to the policy's own
      // namespace) rather than guess, but say so — a cross-namespace peer
      // rendered this way matches nothing.
      console.warn(`Cilium peer ${JSON.stringify(labels)} has no namespace; selector is scoped to ${pod.pod.pod_namespace || 'default'}`);
      return labels;
    }
    if (peerNamespace === (pod.pod.pod_namespace || 'default')) return labels;
    return { ...labels, [CILIUM_NAMESPACE_LABEL]: peerNamespace };
  };

  const hostNetworkPeer = (namespace: string, name: string, node: string): ResolvedPeer => ({
    entities: [...HOST_NETWORK_ENTITIES],
    hostNetworkComment: hostNetworkPeerComment('cilium', namespace, name, node),
  });

  // Helper to create Cilium peer fields
  const resolvePeerLabels = async (peerInfo: PeerInfo): Promise<ResolvedPeer> => {
    const { identity } = peerInfo;

    if (identity.svcName) {
      // No selector means no endpointSelector, and Cilium evaluates egress
      // after the service translation, so a CIDR on the ClusterIP never
      // matches either. Only the API server has an entity standing for it.
      if (identity.svcNoSelector) {
        const ns = identity.svcNamespace || 'default';
        if (isKubeApiserverService(ns, identity.svcName)) {
          return {
            entities: [KUBE_APISERVER_ENTITY],
            comment: selectorlessServiceComment(ns, identity.svcName, peerInfo.ip, 'kube-apiserver'),
          };
        }
        const cidr = peerCIDR(peerInfo.ip);
        if (cidr === null) return {};
        return { cidr, comment: selectorlessServiceComment(ns, identity.svcName, peerInfo.ip, 'cidr') };
      }
      // A Service fronting host-network pods fronts node IPs — entities, not
      // an endpointSelector built from the Service selector.
      const backends = hostNetworkServiceBackends(await listPods(), identity.svcNamespace, identity.svcSelector);
      if (backends.length > 0) {
        return {
          entities: [...HOST_NETWORK_ENTITIES],
          hostNetworkComment: hostNetworkServiceComment(
            'cilium', identity.svcNamespace || 'default', identity.svcName, backends, peerInfo.ip,
          ),
        };
      }
      // The Service's own selector, never a label guessed from its name —
      // see the sibling comment in networkPolicyGenerator.
      if (!identity.svcSelector) {
        const cidr = peerCIDR(peerInfo.ip);
        if (cidr === null) return {};
        return { cidr, comment: unattributedPeerComment(peerInfo.ip, undefined, `${identity.svcNamespace || 'default'}/${identity.svcName}`) };
      }
      return { selector: { matchLabels: withPeerNamespace(identity.svcSelector, identity.svcNamespace) } };
    } else if (identity.podName) {
      const facts = await getPeerPodFacts(identity.podName);
      const hostNetwork = identity.hostNetwork ?? facts.hostNetwork;
      if (hostNetwork === true) {
        return hostNetworkPeer(
          identity.podNamespace || facts.namespace || 'default',
          identity.workloadName || facts.workloadName || identity.podName,
          identity.nodeName || facts.nodeName || peerInfo.ip,
        );
      }
      // A stored peer whose record carries no labels: pin the IP, no selector.
      const labels = facts.labels || identity.podLabels || null;
      if (!labels && identity.stored) {
        const cidr = peerCIDR(peerInfo.ip);
        return cidr === null ? {} : { cidr };
      }
      // Say so when the selector is the pod's own labels or the guess below,
      // not when it is a stored selector, wherever the labels were read from:
      // the by-name record, or the identity when that read found nothing.
      const ownLabels = facts.labels ? facts.ownLabels === true : identity.podLabels ? identity.podLabelsOwn === true : true;
      const selectorComment = options.selectorNotes && ownLabels
        ? peerSelectorComment(identity.podNamespace || facts.namespace || 'default', identity.podName, labels)
        : undefined;
      return {
        selector: {
          matchLabels: withPeerNamespace(labels || { app: identity.podName }, identity.podNamespace || facts.namespace),
        },
        ...(selectorComment && { comment: selectorComment }),
      };
    } else {
      // External IP - the host mask follows the address family: /32 for IPv4,
      // /128 for IPv6 (a /32 on a v6 address would cover 2^96 hosts rather than
      // the single peer we observed). An unparseable IP resolves to neither a
      // selector nor a CIDR, and the caller drops the rule.
      const cidr = peerCIDR(peerInfo.ip);
      if (cidr === null) return {};
      if (identity.unattributed) {
        return { cidr, comment: unattributedPeerComment(identity.unattributed.ip, identity.unattributed.at, identity.unattributed.service, identity.unattributed.reason) };
      }
      return { cidr };
    }
  };

  // Rules are emitted in bytewise peer-IP order, matching advisor/llm-bridge.
  // Two rules for one IP (it changed hands between flows) order by identity key.
  const sortedByPeerIP = <T extends { peer: PeerInfo }>(map: Map<string, T>): T[] =>
    Array.from(map.values()).sort((a, b) => {
      if (a.peer.ip !== b.peer.ip) return a.peer.ip < b.peer.ip ? -1 : 1;
      const ka = identityKey(a.peer.identity);
      const kb = identityKey(b.peer.identity);
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });

  const parsePorts = (ports: Set<string>): CiliumPortRule[] => {
    const portProtocols: PortProtocol[] = Array.from(ports).map((portStr) => {
      const [protocol, port] = portStr.split(':');
      return { port, protocol: protocol.toUpperCase() };
    });
    return portProtocols.length > 0 ? [{ ports: portProtocols }] : [];
  };

  // Every host-network peer renders to the same `[host, remote-node]`
  // entities, so peers with the same port list would be pure duplicates.
  // One entities rule per distinct (direction, port list); later peers with
  // the same ports only add their comment line. Keyed the way the advisor and
  // llm-bridge key it so all three emit the same rule count.
  const hostPortKey = (ports: Set<string>): string =>
    Array.from(ports)
      .map((p) => { const [protocol, port] = p.split(':'); return `${port}/${protocol.toUpperCase()}`; })
      .sort()
      .join(',');
  const addHostComment = (rule: { comments?: string[] }, comment: string) => {
    rule.comments = rule.comments ?? [];
    if (!rule.comments.includes(comment)) rule.comments.push(comment);
  };

  // Build ingress rules
  const ingressRules: CiliumIngressRule[] = [];
  const ingressHostRules = new Map<string, CiliumIngressRule>();
  for (const { peer, ports, unmapped } of sortedByPeerIP(ingressMap)) {
    const resolved = await resolvePeerLabels(peer);
    const portComments = unmappedServicePortComments(peer.identity, unmapped);
    // A Cilium rule with neither fromEndpoints nor fromCIDR nor fromEntities selects
    // ALL peers, so an unparseable IP must drop the rule rather than silently widen it.
    if (!resolved.selector && !resolved.cidr && !resolved.entities) continue;
    if (resolved.entities && resolved.hostNetworkComment) {
      const key = hostPortKey(ports);
      let hostRule = ingressHostRules.get(key);
      if (!hostRule) {
        hostRule = {
          id: `ingress-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
          fromEntities: resolved.entities,
          toPorts: parsePorts(ports),
        };
        ingressHostRules.set(key, hostRule);
        ingressRules.push(hostRule);
      }
      for (const line of [resolved.hostNetworkComment, ...portComments]) addHostComment(hostRule, line);
      continue;
    }
    const lines = [...(resolved.comment ? [resolved.comment] : []), ...portComments];
    const rule: CiliumIngressRule = {
      id: `ingress-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      toPorts: parsePorts(ports),
      ...(lines.length > 0 && { comments: lines }),
    };
    if (resolved.selector) {
      rule.fromEndpoints = [resolved.selector];
    } else if (resolved.cidr) {
      rule.fromCIDR = [resolved.cidr];
    } else if (resolved.entities) {
      rule.fromEntities = resolved.entities;
    }
    ingressRules.push(rule);
  }

  // Build egress rules
  const egressRules: CiliumEgressRule[] = [];
  const egressHostRules = new Map<string, CiliumEgressRule>();
  for (const { peer, ports, unmapped } of sortedByPeerIP(egressMap)) {
    const resolved = await resolvePeerLabels(peer);
    const portComments = unmappedServicePortComments(peer.identity, unmapped);
    // A Cilium rule with neither toEndpoints nor toCIDR nor toEntities selects
    // ALL peers, so an unparseable IP must drop the rule rather than silently widen it.
    if (!resolved.selector && !resolved.cidr && !resolved.entities) continue;
    if (resolved.entities && resolved.hostNetworkComment) {
      const key = hostPortKey(ports);
      let hostRule = egressHostRules.get(key);
      if (!hostRule) {
        hostRule = {
          id: `egress-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
          toEntities: resolved.entities,
          toPorts: parsePorts(ports),
        };
        egressHostRules.set(key, hostRule);
        egressRules.push(hostRule);
      }
      for (const line of [resolved.hostNetworkComment, ...portComments]) addHostComment(hostRule, line);
      continue;
    }
    const lines = [...(resolved.comment ? [resolved.comment] : []), ...portComments];
    const rule: CiliumEgressRule = {
      id: `egress-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      toPorts: parsePorts(ports),
      ...(lines.length > 0 && { comments: lines }),
    };
    if (resolved.selector) {
      rule.toEndpoints = [resolved.selector];
    } else if (resolved.cidr) {
      rule.toCIDR = [resolved.cidr];
    } else if (resolved.entities) {
      rule.toEntities = resolved.entities;
    }
    egressRules.push(rule);
  }

  // Target pod labels: see the sibling comment in networkPolicyGenerator.
  const resourceName = pod.pod.pod_identity || pod.pod.pod_name;
  const target = podSelector(pod.pod);
  const targetPodLabels: Record<string, string> = target.labels ?? { app: pod.pod.pod_name };

  const warnings = [
    // Same caveat as the standard generator: a host-network target is not an
    // endpoint Cilium can select with a namespaced endpointSelector. Warn,
    // do not silently hand over an inert policy. (A CCNP + nodeSelector is the
    // real answer and is deliberately not generated here.)
    ...(isHostNetworkTarget(pod) ? hostNetworkTargetWarning('cilium', pod.pod.pod_namespace || 'default', hostNetworkTargetName(pod)) : []),
    ...(options.selectorNotes ? targetSelectorComments(pod, target) : []),
  ];

  const policy: CiliumNetworkPolicy = {
    ...(warnings.length > 0 && { warnings }),
    apiVersion: 'cilium.io/v2',
    kind: 'CiliumNetworkPolicy',
    metadata: {
      name: `${resourceName}-cilium-policy`,
      namespace: pod.pod.pod_namespace || 'default',
    },
    spec: {
      endpointSelector: { matchLabels: targetPodLabels },
      // Keyed off the direction being OBSERVED, not off the rule list
      // surviving — see the sibling comment in networkPolicyGenerator. Since
      // unparseable peers are now dropped, a direction can observe traffic and
      // still end with no rules, and flipping defaultDeny to false there would
      // turn "deny everything not listed" into "restrict nothing".
      // Nothing observed in either direction is the reference deny-all
      // (cilium_default_deny golden); left false the policy restricts nothing.
      defaultDeny: ingressMap.size === 0 && egressMap.size === 0
        ? { ingress: true, egress: true }
        : {
          ingress: ingressMap.size > 0,
          egress: egressMap.size > 0,
        },
      ...(ingressRules.length > 0 && { ingress: ingressRules }),
      ...(egressRules.length > 0 && { egress: egressRules }),
    },
  };

  return policy;
}

/**
 * Whether a rule renders: it names at least one endpoint selector, CIDR or
 * entity. A rule with none selects every peer (with only `toPorts`, every
 * peer on those ports), so a rule the editor holds with no peers is left out
 * of the YAML rather than exported as allow-all; the editor says so on the
 * rule. An empty selector (`matchLabels: {}`) is an explicit peer and counts.
 */
export function ciliumRuleHasPeers(rule: CiliumIngressRule | CiliumEgressRule): boolean {
  const r = rule as CiliumIngressRule & CiliumEgressRule;
  return [r.fromEndpoints, r.fromCIDR, r.fromEntities, r.toEndpoints, r.toCIDR, r.toEntities].some((peers) => (peers?.length ?? 0) > 0);
}

/** A Cilium `toPorts` port: 0-65535 (0 is any port) or a named port. */
export function isValidCiliumPort(port: string): boolean {
  return /^[0-9]+$/.test(port) ? Number(port) <= 65535 : /^(?=.{1,15}$)(?=.*[a-z])[a-z0-9]+(-[a-z0-9]+)*$/.test(port);
}

/**
 * Every port the CRD rejects in the rules that render, as
 * `<direction> rule <n>: port "<value>"`. Cilium takes 0-65535 (0 is any
 * port) or a named port. The editor's port field is free text, and nothing in
 * it says an empty field means "any port", so empty is flagged, not guessed.
 */
export function invalidCiliumPorts(policy: CiliumNetworkPolicy): string[] {
  const out: string[] = [];
  (['ingress', 'egress'] as const).forEach((dir) => {
    (policy.spec[dir] ?? []).forEach((rule: CiliumIngressRule | CiliumEgressRule, i) => {
      if (!ciliumRuleHasPeers(rule)) return;
      (rule.toPorts ?? []).flatMap((r) => r.ports).filter((p) => !isValidCiliumPort(p.port))
        .forEach((p) => out.push(`${dir} rule ${i + 1}: port "${p.port}"`));
    });
  });
  return out;
}

/** Every malformed CIDR in the rules that render, as
 *  `<direction> rule <n>: cidr "<value>"`. Typed values only (see invalidPolicyCidrs). */
export function invalidCiliumCidrs(policy: CiliumNetworkPolicy): string[] {
  const out: string[] = [];
  (['ingress', 'egress'] as const).forEach((dir) => {
    (policy.spec[dir] ?? []).forEach((rule: CiliumIngressRule | CiliumEgressRule, i) => {
      if (!ciliumRuleHasPeers(rule)) return;
      const r = rule as CiliumIngressRule & CiliumEgressRule;
      [...(r.fromCIDR ?? []), ...(r.toCIDR ?? [])].filter((c) => !isValidCidr(c))
        .forEach((c) => out.push(`${dir} rule ${i + 1}: cidr "${c}"`));
    });
  });
  return out;
}

/** A numeric port as a plain decimal (`0080` → `80`); names as typed. */
const ciliumPortValue = (port: string): string => (/^[0-9]+$/.test(port) ? String(Number(port)) : port);

export function ciliumPolicyToYAML(policy: CiliumNetworkPolicy): string {
  const yaml: string[] = [];

  yaml.push(...yamlComments(policy.warnings));
  yaml.push(`apiVersion: ${quoteYamlValue(policy.apiVersion)}`);
  yaml.push(`kind: ${quoteYamlValue(policy.kind)}`);
  yaml.push('metadata:');
  yaml.push(`  name: ${quoteYamlValue(policy.metadata.name)}`);
  yaml.push(`  namespace: ${quoteYamlValue(policy.metadata.namespace)}`);
  yaml.push('spec:');

  // Endpoint selector
  yaml.push('  endpointSelector:');
  yaml.push('    matchLabels:');
  Object.entries(policy.spec.endpointSelector.matchLabels).forEach(([key, value]) => {
    yaml.push(`      ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`);
  });

  // Default deny
  if (policy.spec.defaultDeny.ingress || policy.spec.defaultDeny.egress) {
    yaml.push('  enableDefaultDeny:');
    yaml.push(`    ingress: ${policy.spec.defaultDeny.ingress}`);
    yaml.push(`    egress: ${policy.spec.defaultDeny.egress}`);
  }

  const ingress = (policy.spec.ingress ?? []).filter(ciliumRuleHasPeers);
  const egress = (policy.spec.egress ?? []).filter(ciliumRuleHasPeers);

  // The CRD requires an ingress or egress section (spec anyOf), and Cilium's
  // form for "deny this direction, allow nothing" is a single empty rule.
  const denyOnly = (dir: 'ingress' | 'egress') => policy.spec.defaultDeny[dir] && (dir === 'ingress' ? ingress : egress).length === 0;

  // Ingress rules
  if (denyOnly('ingress')) {
    yaml.push('  ingress:');
    yaml.push('  - {}');
  } else if (ingress.length > 0) {
    yaml.push('  ingress:');
    ingress.forEach((rule) => {
      yaml.push(...yamlComments(rule.comments, '  '));
      yaml.push('  -');
      if (rule.fromEntities && rule.fromEntities.length > 0) {
        yaml.push('    fromEntities:');
        // Entity names are a fixed lowercase/hyphen vocabulary; quoteYamlValue
        // would needlessly quote the hyphen in remote-node.
        rule.fromEntities.forEach((entity) => {
          yaml.push(`    - ${entity}`);
        });
      }
      if (rule.fromEndpoints && rule.fromEndpoints.length > 0) {
        yaml.push('    fromEndpoints:');
        rule.fromEndpoints.forEach((ep) => {
          yaml.push('    - matchLabels:');
          Object.entries(ep.matchLabels).forEach(([key, value]) => {
            yaml.push(`        ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`);
          });
        });
      }
      if (rule.fromCIDR && rule.fromCIDR.length > 0) {
        yaml.push('    fromCIDR:');
        rule.fromCIDR.forEach((cidr) => {
          yaml.push(`    - ${quoteYamlValue(cidr)}`);
        });
      }
      if (rule.toPorts && rule.toPorts.length > 0) {
        yaml.push('    toPorts:');
        rule.toPorts.forEach((portRule) => {
          yaml.push('    - ports:');
          portRule.ports.forEach((pp) => {
            yaml.push(`      - port: "${ciliumPortValue(pp.port)}"`);
            yaml.push(`        protocol: ${pp.protocol}`);
          });
        });
      }
    });
  }

  // Egress rules
  if (denyOnly('egress')) {
    yaml.push('  egress:');
    yaml.push('  - {}');
  } else if (egress.length > 0) {
    yaml.push('  egress:');
    egress.forEach((rule) => {
      yaml.push(...yamlComments(rule.comments, '  '));
      yaml.push('  -');
      if (rule.toEntities && rule.toEntities.length > 0) {
        yaml.push('    toEntities:');
        // Entity names are a fixed lowercase/hyphen vocabulary; quoteYamlValue
        // would needlessly quote the hyphen in remote-node.
        rule.toEntities.forEach((entity) => {
          yaml.push(`    - ${entity}`);
        });
      }
      if (rule.toEndpoints && rule.toEndpoints.length > 0) {
        yaml.push('    toEndpoints:');
        rule.toEndpoints.forEach((ep) => {
          yaml.push('    - matchLabels:');
          Object.entries(ep.matchLabels).forEach(([key, value]) => {
            yaml.push(`        ${quoteYamlValue(key)}: ${quoteYamlValue(value)}`);
          });
        });
      }
      if (rule.toCIDR && rule.toCIDR.length > 0) {
        yaml.push('    toCIDR:');
        rule.toCIDR.forEach((cidr) => {
          yaml.push(`    - ${quoteYamlValue(cidr)}`);
        });
      }
      if (rule.toPorts && rule.toPorts.length > 0) {
        yaml.push('    toPorts:');
        rule.toPorts.forEach((portRule) => {
          yaml.push('    - ports:');
          portRule.ports.forEach((pp) => {
            yaml.push(`      - port: "${ciliumPortValue(pp.port)}"`);
            yaml.push(`        protocol: ${pp.protocol}`);
          });
        });
      }
    });
  }

  return yaml.join('\n');
}
