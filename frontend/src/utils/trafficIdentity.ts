import type { NetworkTraffic, PodInfo, ServiceInfo } from '../types';
import { apiClient } from '../services/api';
import { specNodeName } from './hostNetwork';
import { podSelector } from './selectorLabels';
import {
  buildPeerIndex,
  isPlaceholderPod,
  mayBeUncheckedClusterAddress,
  peerSelectorLabels,
  podEligibleAt,
  parseBrokerTime,
  resolvePeer,
  serviceSelector,
  type PeerIndex,
  type UnattributedReason,
} from './peerResolution';

export interface TrafficIdentity {
  podName?: string;
  podNamespace?: string;
  podLabels?: Record<string, string>;
  /** `podLabels` are the pod's own labels, not its workload's stored selector
   *  (utils/selectorLabels). The generators say so above the rule; absent, the
   *  labels are a stored selector and need no note. */
  podLabelsOwn?: boolean;
  svcName?: string;
  svcNamespace?: string;
  svcSelector?: Record<string, string>;
  /** The Service exists but has no `spec.selector` (`default/kubernetes`,
   *  operator-managed Endpoints): nothing selects its backends, so the
   *  generators pin the ClusterIP with a note, or Cilium's `kube-apiserver` entity. */
  svcNoSelector?: boolean;
  /** `pod.spec.hostNetwork` of the resolved pod. `true` means the peer IP is a
   *  NODE IP and no podSelector can match it; undefined when the broker did
   *  not report it (legacy) or the peer is a Service / external. */
  hostNetwork?: boolean;
  /** Node the resolved pod runs on — used only to annotate host-network peers. */
  nodeName?: string;
  /** Owning workload name (Deployment/DaemonSet/...) when the broker knows it. */
  workloadName?: string;
  /** Identity came from the row's stored `peer_*` fields (resolved by the
   *  broker at ingest), not from a by-IP lookup. */
  stored?: boolean;
  /** No pod may be selected for this row: the start-time guard excluded
   *  every pod that ever held the IP (the flow predates the current holder),
   *  or the stored peer is gone from the broker, or no pod ever held the
   *  private address and the Service or pod lookup failed (`reason`; it may be one;
   *  utils/peerResolution `mayBeUncheckedClusterAddress`). Rendered as an ipBlock
   *  with the `unattributed peer` comment, never as a selector. `at` is the
   *  row's `time_stamp` verbatim. `service` (`<ns>/<name>`) is set when the IP
   *  is a Service ClusterIP whose selector is unknown (spec never stored). */
  unattributed?: { ip: string; at: string; service?: string; reason?: UnattributedReason };
  isExternal: boolean;
}

function podIdentityFromRecord(podInfo: PodInfo): TrafficIdentity {
  return {
    podName: podInfo.pod_name,
    podNamespace: podInfo.pod_namespace || undefined,
    podLabels: peerSelectorLabels(podInfo) ?? undefined,
    ...(podSelector(podInfo).source === 'pod' && { podLabelsOwn: true }),
    hostNetwork: typeof podInfo.host_network === 'boolean' ? podInfo.host_network : undefined,
    nodeName: podInfo.node_name || specNodeName(podInfo) || undefined,
    workloadName: podInfo.workload_name || undefined,
    isExternal: false,
  };
}

/** The Service's `spec` is known and carries no selector. `service_spec` is
 *  nullable on the broker, so a missing spec is unknown, not selector-less. */
export function serviceHasNoSelector(serviceInfo: ServiceInfo): boolean {
  const spec = (serviceInfo.service_spec as Record<string, unknown> | undefined)?.spec;
  if (!spec || typeof spec !== 'object') return false;
  return serviceSelector(serviceInfo) === undefined;
}

function serviceIdentity(serviceInfo: ServiceInfo): TrafficIdentity {
  return {
    svcName: serviceInfo.svc_name ?? undefined,
    svcNamespace: serviceInfo.svc_namespace || undefined,
    svcSelector: serviceSelector(serviceInfo),
    ...(serviceHasNoSelector(serviceInfo) && { svcNoSelector: true }),
    isExternal: false,
  };
}

/** A Service's identity for one row. Its selector is what the generators
 *  render, so a Service whose `spec` the broker never stored has nothing to
 *  render and nothing may be guessed from its name: the row is unattributed
 *  (pinned ipBlock / CIDR with the comment), as a stored Service peer in the
 *  same state already is. `at` is the row's `time_stamp`. */
function serviceRowIdentity(serviceInfo: ServiceInfo, ip: string, at: string): TrafficIdentity {
  if (!serviceSelector(serviceInfo) && !serviceHasNoSelector(serviceInfo)) {
    const service = `${serviceInfo.svc_namespace || 'default'}/${serviceInfo.svc_name}`;
    return { isExternal: true, unattributed: { ip, at, service } };
  }
  return serviceIdentity(serviceInfo);
}

/**
 * By-IP resolution against the broker, following the advisor's priority:
 * Service ClusterIP, then pod, then external.
 *
 * `at` (a row's `time_stamp`) is passed to the broker as `?at=` so a broker
 * that supports it excludes pods started after the flow — and the same guard
 * is applied here on the returned record (known start, not after the flow),
 * because a broker predating `?at=` ignores the parameter and returns the
 * current holder. A guarded-out result is `{ isExternal: true, unattributed }`,
 * as is a private address no pod holds whose Service or pod lookup failed
 * (a 404 is "not one"; any other failure leaves it unchecked).
 *
 * `services` is a Service listing the caller holds: an address in it is that
 * Service with no `/svc/ip` read, and one not in it is not a Service when
 * `/svc/ip` fails.
 */
export async function resolveTrafficIdentity(ip: string, at?: string, services?: readonly ServiceInfo[]): Promise<TrafficIdentity> {
  if (!ip) {
    return { isExternal: true };
  }

  // Priority 1: the Service whose ClusterIP it is, from the listing, else /svc/ip.
  let serviceUnchecked = false;
  const listed = services?.find((s) => s.svc_ip === ip && s.svc_name);
  if (listed) return serviceRowIdentity(listed, ip, at ?? '');
  try {
    const serviceInfo = await apiClient.getServiceByIP(ip);
    if (serviceInfo && serviceInfo.svc_name) {
      return serviceRowIdentity(serviceInfo, ip, at ?? '');
    }
  } catch {
    // Service lookup failed (not a 404): continue to pod lookup, but the
    // address may still be a ClusterIP, unless the listing says it is not.
    serviceUnchecked = !services;
  }

  // Priority 2: Try to get pod info from API (checks all namespaces)
  let podUnchecked = false;
  try {
    const podInfo = await apiClient.getPodDetailsByIP(ip, at);
    if (podInfo && podInfo.pod_name) {
      if (at !== undefined && !podEligibleAt(podInfo, parseBrokerTime(at))) {
        return { isExternal: true, unattributed: { ip, at } };
      }
      return podIdentityFromRecord(podInfo);
    }
  } catch {
    // Pod lookup failed (not a 404): the address may still be a pod.
    podUnchecked = true;
  }

  // A lookup that failed cannot say a private address is external. The
  // Service lookup is named first: the address may be a ClusterIP.
  if ((serviceUnchecked || podUnchecked) && mayBeUncheckedClusterAddress(ip)) {
    return { isExternal: true, unattributed: { ip, at: at ?? '', reason: serviceUnchecked ? 'service-lookup-failed' : 'pod-lookup-failed' } };
  }

  // Priority 3: External traffic
  return { isExternal: true };
}

/**
 * Listings the caller already holds (the map's `/pod/info` and `/svc/info`),
 * supplied so a policy generation does not download them again. Either may
 * be absent, in which case the resolver fetches as before.
 */
export interface IdentitySources {
  pods?: readonly PodInfo[] | null;
  services?: readonly ServiceInfo[] | null;
}

/**
 * Per-row identity resolution for a policy generation.
 *
 * One `/pod/info` listing is fetched up front (or taken from `sources`) and
 * every row is attributed against it (utils/peerResolution): stored `peer_*`
 * first, then the guarded by-IP fallback. Service ClusterIPs come from the
 * supplied `services` listing when it has them, else from `/svc/ip`, cached.
 * When the listing is unavailable the resolver degrades to
 * `resolveTrafficIdentity(ip, row.time_stamp, services)` per distinct (ip, time),
 * which still applies the guard on whatever the broker returns.
 */
export interface RowIdentityResolver {
  resolve(row: NetworkTraffic): Promise<TrafficIdentity>;
  /** The listing the rows were attributed against; null when it failed. */
  pods: readonly PodInfo[] | null;
  index: PeerIndex | null;
}

/** A `/svc/ip` lookup that failed (not a 404): the address may or may not be a ClusterIP. */
const LOOKUP_FAILED = Symbol('service lookup failed');

export async function createRowIdentityResolver(sources: IdentitySources = {}): Promise<RowIdentityResolver> {
  let pods: readonly PodInfo[] | null;
  if (Array.isArray(sources.pods) && sources.pods.length > 0) {
    pods = sources.pods;
  } else {
    try {
      const listing = await apiClient.getAllPods();
      pods = Array.isArray(listing) && listing.length > 0 ? listing : null;
    } catch {
      pods = null;
    }
  }
  const index = pods ? buildPeerIndex(pods, Array.isArray(sources.services) ? sources.services : []) : null;

  // A supplied listing answers "not a Service" for an address it lacks when
  // `/svc/ip` fails; without one, a failed lookup leaves it unchecked.
  const servicesListed = Array.isArray(sources.services);
  const serviceByIp = new Map<string, Promise<ServiceInfo | null | typeof LOOKUP_FAILED>>();
  const lookupService = (ip: string): Promise<ServiceInfo | null | typeof LOOKUP_FAILED> => {
    let p = serviceByIp.get(ip);
    if (!p) {
      const listed = index?.servicesByIp.get(ip);
      p = listed ? Promise.resolve(listed) : apiClient.getServiceByIP(ip).catch(() => (servicesListed ? null : LOOKUP_FAILED));
      serviceByIp.set(ip, p);
    }
    return p;
  };

  const byIpAt = new Map<string, Promise<TrafficIdentity>>();
  const lookupByIpAt = (ip: string, at: string): Promise<TrafficIdentity> => {
    const key = `${ip}@${at}`;
    let p = byIpAt.get(key);
    if (!p) {
      p = resolveTrafficIdentity(ip, at, Array.isArray(sources.services) ? sources.services : undefined);
      byIpAt.set(key, p);
    }
    return p;
  };

  const resolve = async (row: NetworkTraffic): Promise<TrafficIdentity> => {
    const ip = row.traffic_in_out_ip;
    if (!ip) return { isExternal: true };

    if (!index) {
      // No listing: the broker does the by-IP work, guarded here too.
      return lookupByIpAt(ip, row.time_stamp);
    }

    const peer = resolvePeer(row, index);
    switch (peer.kind) {
      case 'pod':
      case 'node': {
        // A stored peer that is gone from the broker (or whose uid changed)
        // has nothing to select: unattributed, never re-resolved by IP.
        if (isPlaceholderPod(peer.pod)) return { isExternal: true, unattributed: { ip, at: row.time_stamp } };
        const identity = podIdentityFromRecord(peer.pod);
        if (peer.kind === 'node' && identity.hostNetwork === undefined) identity.hostNetwork = true;
        if (peer.stored) identity.stored = true;
        return identity;
      }
      case 'service': {
        if (!peer.stored && peer.svc) return serviceRowIdentity(peer.svc, ip, row.time_stamp);
        // The Service of that namespace/name must still front this
        // ClusterIP. A different name on the IP means the ClusterIP was
        // recycled; gone, or a spec the broker never stored ⇒ unattributed.
        // A Service known to have no selector is still that Service.
        const found = await lookupService(ip);
        const svc = found === LOOKUP_FAILED ? null : found;
        const same = svc && svc.svc_name === peer.name && (svc.svc_namespace || undefined) === (peer.namespace || undefined);
        if (!same || !svc) return { isExternal: true, unattributed: { ip, at: row.time_stamp } };
        if (!serviceSelector(svc) && !serviceHasNoSelector(svc)) return { isExternal: true, unattributed: { ip, at: row.time_stamp } };
        return { ...serviceIdentity(svc), stored: true };
      }
      case 'unattributed':
        return { isExternal: true, unattributed: { ip: peer.ip, at: peer.at } };
      case 'unknown': {
        // No pod ever held the IP: Service ClusterIP, else external. A
        // lookup that failed cannot say it is not a ClusterIP.
        const svc = await lookupService(ip);
        if (svc === LOOKUP_FAILED) return mayBeUncheckedClusterAddress(ip) ? { isExternal: true, unattributed: { ip, at: row.time_stamp, reason: 'service-lookup-failed' } } : { isExternal: true };
        return svc && svc.svc_name ? serviceRowIdentity(svc, ip, row.time_stamp) : { isExternal: true };
      }
    }
  };

  return { resolve, pods, index };
}
