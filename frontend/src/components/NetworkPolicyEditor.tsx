import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Plus, Trash2, X, ChevronDown, ChevronRight, AlertCircle, RefreshCw } from 'lucide-react';
import type { PodInfo, PodNodeData, ServiceInfo } from '../types';
import type { SeccompAction } from '../types/seccompProfile';
import { EntitiesPeer, HostNetworkWarningBanner, RuleComments } from './HostNetworkNotes';
import { CILIUM_NAMESPACE_LABEL } from '../types/ciliumPolicy';
import { useClusterEnvironment } from '../hooks/useClusterEnvironment';
import { PolicyAdvisoryNotice } from './PolicyEditor/CniMismatchNotice';
import {
  recommendedPolicyType,
  enforcementAdvisory,
  denyAllAdvisory,
  describeDenied,
  incompleteSyscallsAdvisory,
  incompleteTrafficAdvisory,
  syscallsReadFailedAdvisory,
  type DeniedDirection,
  type DenyAllCause,
} from '../utils/cniPolicySupport';
import { ipBlockScope } from '../utils/ipBlockScope';
import { isValidCidr } from '../utils/ipCidr';
import { isValidPolicyPort, ruleHasPeers } from '../utils/networkPolicyGenerator';
import { ciliumRuleHasPeers, isValidCiliumPort } from '../utils/ciliumPolicyGenerator';
import type { IdentitySources } from '../utils/trafficIdentity';
import { PartialCaptureWarning } from './Seccomp/PartialCaptureWarning';
import { useWorkloadCapture } from '../hooks/useWorkloadCapture';
import { SECCOMP_ACTIONS, ARCHITECTURES, SECCOMP_ACTION_DESCRIPTIONS } from '../types/seccompProfile';
import { CR_ARCHITECTURES, CR_DEFAULT_ACTIONS, CR_RULE_ACTIONS } from '../types/seccompWorkload';
import { PolicyHeader } from './PolicyEditor';
import { Modal } from './ui/Modal';
import {
  useNetworkPolicyEditor,
  useCiliumPolicyEditor,
  useSeccompProfileEditor,
  useSyscallAutocomplete,
  usePolicyExport,
  SECCOMP_EXPORT_FORMATS,
  NETWORK_EXPORT_FORMATS,
  policyTypeForNetworkFormat,
  type NetworkExportFormat,
  type PolicyType,
  type SeccompExportFormat,
} from '../hooks/policyEditor';

/** A workload as the builder receives it. usePodData sets `trafficError` /
 *  `syscallsError` when a member pod's read failed or timed out: the empty
 *  list is then unknown, not "no traffic". */
export type PolicyWorkload = PodNodeData & { trafficError?: boolean; syscallsError?: boolean };

interface NetworkPolicyEditorProps {
  isOpen: boolean;
  onClose: () => void;
  pod: PolicyWorkload | null;
  allPods?: PodNodeData[];
  /** Tab to open on. Defaults to the network policy. */
  initialPolicyType?: PolicyType;
  /** The app's pod and Service listings; generation reuses them instead of
   *  downloading `/pod/info` again. */
  podsLookup?: PodInfo[];
  services?: ServiceInfo[];
}

/** On a rule with no peers. An empty peer list matches every peer, so the
 *  renderers leave such a rule out of the YAML (ruleHasPeers /
 *  ciliumRuleHasPeers): what the rule does is allow nothing. */
const PeerlessRuleNotice: React.FC<{ missing: string; add: string }> = ({ missing, add }) => (
  <p className="text-xs text-hubble-warning">
    No {missing}: this rule allows nothing and is left out of the YAML. Add {add} to include it.
  </p>
);

/** In place of the label chips of a selector with no labels: an empty selector
 *  selects everything in its scope, and the chip row says so. */
const EmptySelectorBadge: React.FC<{ text: string }> = ({ text }) => (
  <div className="flex flex-wrap gap-1 mb-2">
    <span className="bg-hubble-accent/20 text-hubble-accent px-2 py-1 rounded text-xs">{text}</span>
  </div>
);

/** On a rule with peers but no ports: an empty port list matches every port. */
const AllPortsNote = () => <p className="text-xs text-tertiary italic">All ports: no port restriction</p>;

/** Shown in place of a kguardian CR its CRD would reject (kguardianCrIssues). */
const CrBlockedNotice: React.FC<{ issues: string[] }> = ({ issues }) => (
  <div role="alert" className="bg-hubble-error/10 border border-hubble-error/40 text-hubble-error text-xs rounded-lg p-3">
    The kguardian SeccompProfile CRD does not accept {issues.join(', ')}. Pick a supported value in the visual editor, or
    export as the Security Profiles Operator CR or raw JSON, which take the full seccomp vocabulary.
  </div>
);

/** Shown in place of a NetworkPolicy with a port the API server rejects. */
const InvalidPortsNotice: React.FC<{ issues: string[]; lowest: 0 | 1 }> = ({ issues, lowest }) => (
  <div role="alert" className="bg-hubble-error/10 border border-hubble-error/40 text-hubble-error text-xs rounded-lg p-3">
    Nothing to export: {issues.join(', ')} is not a valid port. A port is a number from {lowest} to 65535 or a named
    container port (for example http).
  </div>
);

/** Shown in place of a policy with a typed CIDR the API server rejects. */
const InvalidCidrsNotice: React.FC<{ issues: string[] }> = ({ issues }) => (
  <div role="alert" className="bg-hubble-error/10 border border-hubble-error/40 text-hubble-error text-xs rounded-lg p-3">
    Nothing to export: {issues.join(', ')} is not a valid CIDR. A CIDR is an IPv4 or IPv6 address with a prefix
    length (for example 10.0.0.0/8 or fd00::/64).
  </div>
);

/** Border and a11y state for a CIDR input. */
const cidrFieldProps = (cidr: string) => {
  const valid = isValidCidr(cidr);
  return {
    'aria-invalid': !valid,
    title: valid ? undefined : 'An IPv4 or IPv6 address with a prefix length, e.g. 10.0.0.0/8',
    border: valid ? 'border-hubble-border' : 'border-hubble-error',
  };
};

/** The kguardian CR's allowed values, plus the current one when it falls
 *  outside them, so the editor shows what is selected rather than silently
 *  displaying a different option. */
const withCurrent = <T extends string>(allowed: readonly T[], current: T): T[] =>
  allowed.includes(current) ? [...allowed] : [...allowed, current];
const NOT_IN_CR = ' (not accepted by the kguardian CR)';

const NetworkPolicyEditor: React.FC<NetworkPolicyEditorProps> = ({ isOpen, onClose, pod, initialPolicyType, podsLookup, services }) => {
  const env = useClusterEnvironment();
  const { cni } = env;
  const sources = useMemo<IdentitySources>(() => ({ pods: podsLookup, services }), [podsLookup, services]);

  // Default to the kind this cluster can actually enforce, rather than
  // always opening on 'network' and warning afterwards. An explicit
  // initialPolicyType from the caller still wins, and the operator can
  // switch freely: the YAML may be destined for a different cluster,
  // which is why export is never blocked on a mismatch.
  //
  // Derived, not synced. The environment arrives asynchronously and is
  // 'unknown' on the first render, so storing the recommendation in
  // state would latch that first value and never correct itself once
  // the facts land. Keeping the operator's choice as the only state and
  // falling back to the recommendation means the default follows the
  // detected CNI, while an explicit choice wins permanently.
  const [chosenPolicyType, selectPolicyType] = useState<PolicyType | undefined>(initialPolicyType);
  const policyType = chosenPolicyType ?? recommendedPolicyType(cni);
  // The header's Network tab hands back 'network'; coming from the Seccomp
  // tab that must restore whichever network format was in use (Cilium is a
  // policy type internally), not silently drop back to NetworkPolicy.
  const lastNetworkType = useRef<PolicyType>('network');
  useEffect(() => {
    if (policyType !== 'seccomp') lastNetworkType.current = policyType;
  }, [policyType]);
  const selectTab = (t: PolicyType) => selectPolicyType(t === 'network' ? lastNetworkType.current : t);

  const [yamlView, setYamlView] = useState(true); // Default to YAML view

  // What to tell the operator about the kind they are looking at. This
  // covers both questions: whether the CNI understands this policy kind
  // at all, and whether it enforces policy — the second of which used
  // to be missing, so the console could tell someone their policy was
  // fine while the CNI silently ignored it.
  const advisory = enforcementAdvisory(policyType, env);
  const cniMismatch = cni !== 'unknown' && cni !== 'cilium' ? cni : null;
  const ciliumWarning = cniMismatch
    ? `Cluster CNI detected as ${cniMismatch} — CiliumNetworkPolicy is likely not applicable here`
    : null;

  // Network policy management
  const {
    policy,
    setPolicy,
    isLoading: isNetworkPolicyLoading,
    isIngressExpanded,
    setIsIngressExpanded,
    isEgressExpanded,
    setIsEgressExpanded,
    labelInputs,
    setLabelInputs,
    addIngressRule,
    addEgressRule,
    removeIngressRule,
    removeEgressRule,
    addPortToRule,
    removePortFromRule,
    removePeerFromRule,
    updatePeerCIDR,
    updatePort,
    addPeerToRule,
    changePeerType,
    addLabelToPeer,
    removeLabelFromPeer,
    togglePodSelector,
  } = useNetworkPolicyEditor({ pod, isOpen: isOpen && policyType === 'network', sources });

  // Cilium policy management
  const {
    ciliumPolicy,
    setCiliumPolicy,
    isLoading: isCiliumPolicyLoading,
    isIngressExpanded: isCiliumIngressExpanded,
    setIsIngressExpanded: setIsCiliumIngressExpanded,
    isEgressExpanded: isCiliumEgressExpanded,
    setIsEgressExpanded: setIsCiliumEgressExpanded,
    labelInputs: ciliumLabelInputs,
    setLabelInputs: setCiliumLabelInputs,
    toggleDefaultDeny,
    updateEndpointSelectorLabel,
    removeEndpointSelectorLabel,
    addIngressRule: addCiliumIngressRule,
    addEgressRule: addCiliumEgressRule,
    removeIngressRule: removeCiliumIngressRule,
    removeEgressRule: removeCiliumEgressRule,
    addIngressEndpoint,
    removeIngressEndpoint,
    addIngressCIDR,
    removeIngressCIDR,
    updateIngressCIDR,
    addEgressEndpoint,
    removeEgressEndpoint,
    addEgressCIDR,
    removeEgressCIDR,
    updateEgressCIDR,
    addLabelToEndpoint,
    removeLabelFromEndpoint,
    addPortToRule: addCiliumPortToRule,
    removePortFromRule: removeCiliumPortFromRule,
    updatePort: updateCiliumPort,
  } = useCiliumPolicyEditor({ pod, isOpen: isOpen && policyType === 'cilium', sources });

  // Seccomp profile management
  const {
    seccompProfile,
    generationWarning,
    isSyscallsExpanded,
    setIsSyscallsExpanded,
    syscallErrors,
    addSyscallRule,
    removeSyscallRule,
    addSyscallToRule,
    removeSyscallFromRule,
    updateSyscallAction,
    updateDefaultAction,
    toggleArchitecture,
    clearSyscallError,
  } = useSeccompProfileEditor({ pod, isOpen: isOpen && policyType === 'seccomp' });

  // Which capture tier produced the syscalls this profile is built from. The
  // same partial-capture warning as the workload seccomp view — a profile
  // generated from a filtered tier is incomplete and will block the app.
  const seccompCapture = useWorkloadCapture(pod, isOpen && policyType === 'seccomp');
  const [seccompFormat, setSeccompFormat] = useState<SeccompExportFormat>('kguardian');
  // Network export format. Cilium is a policy TYPE internally (its own
  // generator and visual editor) but a FORMAT to the operator, picked next to
  // Audit and NetworkPolicy exactly like the seccomp formats; `audit` keeps
  // the NetworkPolicy generator and only swaps the header lines on export.
  const [auditMode, setAuditMode] = useState(false);
  const networkFormat: NetworkExportFormat = policyType === 'cilium' ? 'cilium' : auditMode ? 'audit' : 'network';
  const selectNetworkFormat = (format: NetworkExportFormat) => {
    setAuditMode(format === 'audit');
    selectPolicyType(policyTypeForNetworkFormat(format));
  };
  // The kguardian CR exports audit-first (SCMP_ACT_LOG) regardless of the
  // generator's ERRNO default; only an action the operator explicitly picks in
  // the visual editor overrides that.
  const [seccompActionTouched, setSeccompActionTouched] = useState(false);
  const updateSeccompDefaultAction = (action: SeccompAction) => {
    setSeccompActionTouched(true);
    updateDefaultAction(action);
  };

  // Syscall autocomplete
  const {
    syscallInputValues,
    syscallSuggestions,
    activeSuggestionIndex,
    handleInputChange: handleSyscallInputChange,
    handleKeyDown: handleSyscallKeyDown,
    clearInput: clearSyscallInput,
  } = useSyscallAutocomplete();

  // Export functionality
  const { copiedToClipboard, handleCopy, handleDownload, getExportContent, crIssues, portIssues, cidrIssues } = usePolicyExport({
    policyType,
    policy,
    ciliumPolicy,
    seccompProfile,
    podName: pod?.pod.pod_name || '',
    podIdentity: pod?.pod.pod_identity || undefined,
    podNamespace: pod?.pod.pod_namespace || 'default',
    yamlView,
    seccompFormat,
    networkFormat,
    pod,
    capture: seccompCapture,
    crDefaultAction: seccompActionTouched && seccompProfile ? seccompProfile.defaultAction : undefined,
  });

  // A policy with no rules still denies every direction it covers. Read the
  // directions off the generated document, not the traffic list, so a
  // workload whose every row was dropped, or edited away, is caught too.
  // Only rules that render count: a peerless rule is left out of the YAML.
  const hasRules = policy ? [...(policy.spec.ingress ?? []), ...(policy.spec.egress ?? [])].some(ruleHasPeers) : false;
  const hasCiliumRules = ciliumPolicy
    ? [...(ciliumPolicy.spec.ingress ?? []), ...(ciliumPolicy.spec.egress ?? [])].some(ciliumRuleHasPeers)
    : false;
  const deniedDirections: DeniedDirection[] =
    policyType === 'network' && policy && !hasRules
      ? (['Ingress', 'Egress'] as const).filter((d) => policy.spec.policyTypes.includes(d))
      : policyType === 'cilium' && ciliumPolicy && !hasCiliumRules
        ? (['Ingress', 'Egress'] as const).filter((d) => ciliumPolicy.spec.defaultDeny[d === 'Ingress' ? 'ingress' : 'egress'])
        : [];
  const denyAll = deniedDirections.length > 0;
  const denyAllCause: DenyAllCause = pod?.trafficError ? 'read-failed' : (pod?.traffic?.length ?? 0) === 0 ? 'no-traffic' : 'no-rules';
  const denyAllNotice = denyAll ? denyAllAdvisory(denyAllCause, deniedDirections) : null;
  // Rules exist but a member pod's read failed: peers may be missing.
  const incompleteNotice = !denyAll && pod?.trafficError && policyType !== 'seccomp' ? incompleteTrafficAdvisory() : null;
  // The same for a profile: some syscall reads failed, or every one did and nothing came back.
  const noSyscalls = !(pod?.syscalls ?? []).some((s) => s.syscalls.trim() !== '');
  const syscallsNotice =
    policyType === 'seccomp' && pod?.syscallsError ? (noSyscalls ? syscallsReadFailedAdvisory() : incompleteSyscallsAdvisory()) : null;

  if (!isOpen || !pod) return null;

  // Show loading state while generating policy
  const isLoading = (policyType === 'network' && isNetworkPolicyLoading) ||
                     (policyType === 'network' && !policy) ||
                     (policyType === 'cilium' && isCiliumPolicyLoading) ||
                     (policyType === 'cilium' && !ciliumPolicy) ||
                     (policyType === 'seccomp' && !seccompProfile);

  return (
    <Modal
      isOpen
      onClose={onClose}
      hideHeader
      ariaLabel="Policy editor"
      className="w-full max-w-7xl h-[90vh]"
      contentClassName="flex-1 min-h-0 flex flex-col"
    >
      {/* Header */}
      <PolicyHeader
            policyType={policyType}
            onPolicyTypeChange={selectTab}
            yamlView={yamlView}
            onYamlViewToggle={() => setYamlView(!yamlView)}
            copiedToClipboard={copiedToClipboard}
            onCopy={handleCopy}
            onDownload={handleDownload}
            onClose={onClose}
            podName={pod.pod.pod_name}
            podNamespace={pod.pod.pod_namespace}
            ciliumWarning={ciliumWarning}
            seccompFormat={seccompFormat}
            onSeccompFormatChange={setSeccompFormat}
            networkFormat={networkFormat}
          />

          {advisory && <PolicyAdvisoryNotice advisory={advisory} />}
          {!isLoading && denyAllNotice && <PolicyAdvisoryNotice advisory={denyAllNotice} />}
          {!isLoading && incompleteNotice && <PolicyAdvisoryNotice advisory={incompleteNotice} />}
          {!isLoading && syscallsNotice && <PolicyAdvisoryNotice advisory={syscallsNotice} />}
          {!isLoading && (
            <HostNetworkWarningBanner
              warnings={policyType === 'network' ? policy?.warnings : policyType === 'cilium' ? ciliumPolicy?.warnings : undefined}
              rules={policyType === 'network'
                ? [...(policy?.spec.ingress ?? []), ...(policy?.spec.egress ?? [])]
                : policyType === 'cilium'
                  ? [...(ciliumPolicy?.spec.ingress ?? []), ...(ciliumPolicy?.spec.egress ?? [])]
                  : []}
            />
          )}
          {policyType === 'seccomp' && !isLoading && (
            <PartialCaptureWarning capture={seccompCapture} compact className="mx-6 mt-4 rounded-surface" />
          )}

          {/* Content */}
          <div className="flex-1 overflow-hidden flex">
            {isLoading ? (
              /* Loading State */
              <div className="flex-1 flex items-center justify-center">
                <div className="text-center">
                  <RefreshCw className="w-12 h-12 text-hubble-accent animate-spin mx-auto mb-4" />
                  <p className="text-lg font-semibold text-primary mb-2">
                    Generating {policyType === 'network' ? 'Network Policy' : policyType === 'cilium' ? 'Cilium Policy' : 'Seccomp Profile'}
                  </p>
                  <p className="text-sm text-tertiary">
                    {policyType === 'seccomp'
                      ? 'Analyzing syscall patterns and building profile rules...'
                      : 'Analyzing traffic patterns and building policy rules...'}
                  </p>
                </div>
              </div>
            ) : yamlView ? (
              /* YAML View */
              <div className="flex-1 p-6 overflow-auto space-y-3">
                {policyType !== 'seccomp' && (
                  <div className="flex flex-wrap items-center gap-1.5" role="radiogroup" aria-label="Network policy format">
                    {NETWORK_EXPORT_FORMATS.map((f) => {
                      // Selectable on a mismatched CNI: the YAML may be for another
                      // cluster, and picking it is what surfaces the advisory.
                      const mismatched = !!(f.requiresCilium && cniMismatch);
                      return (
                        <button
                          key={f.id}
                          role="radio"
                          aria-checked={networkFormat === f.id}
                          title={mismatched ? ciliumWarning ?? f.hint : f.hint}
                          onClick={() => selectNetworkFormat(f.id)}
                          className={`px-3 py-1.5 text-xs rounded-control border transition-colors ${
                            networkFormat === f.id
                              ? 'bg-hubble-accent border-hubble-accent text-white'
                              : mismatched
                                ? 'border-hubble-warning/50 text-hubble-warning hover:border-hubble-warning'
                                : 'border-hubble-border text-secondary hover:border-hubble-accent/50'
                          }`}
                        >
                          {f.label}
                        </button>
                      );
                    })}
                    <span className="text-[11px] text-tertiary ml-1">
                      {NETWORK_EXPORT_FORMATS.find((f) => f.id === networkFormat)?.hint}
                    </span>
                  </div>
                )}
                {policyType === 'seccomp' && (
                  <div className="flex flex-wrap items-center gap-1.5" role="radiogroup" aria-label="Seccomp export format">
                    {SECCOMP_EXPORT_FORMATS.map((f) => (
                      <button
                        key={f.id}
                        role="radio"
                        aria-checked={seccompFormat === f.id}
                        title={f.hint}
                        onClick={() => setSeccompFormat(f.id)}
                        className={`px-3 py-1.5 text-xs rounded-control border transition-colors ${
                          seccompFormat === f.id ? 'bg-hubble-accent border-hubble-accent text-white' : 'border-hubble-border text-secondary hover:border-hubble-accent/50'
                        }`}
                      >
                        {f.label}
                      </button>
                    ))}
                    <span className="text-[11px] text-tertiary ml-1">
                      {SECCOMP_EXPORT_FORMATS.find((f) => f.id === seccompFormat)?.hint}
                      {seccompFormat === 'kguardian' && !seccompActionTouched && ' · exports audit-first (SCMP_ACT_LOG); pick a Default Action in the visual editor to enforce'}
                    </span>
                  </div>
                )}
                {crIssues.length > 0 ? (
                  <CrBlockedNotice issues={crIssues} />
                ) : portIssues.length > 0 || cidrIssues.length > 0 ? (
                  <>
                    {portIssues.length > 0 && <InvalidPortsNotice issues={portIssues} lowest={policyType === 'cilium' ? 0 : 1} />}
                    {cidrIssues.length > 0 && <InvalidCidrsNotice issues={cidrIssues} />}
                  </>
                ) : (
                  <pre className="bg-hubble-dark text-secondary p-4 rounded-lg font-mono text-sm overflow-x-auto">
                    {/* One source of truth for view, copy and download: the export content honours the chosen format. */}
                    {getExportContent() ?? ''}
                  </pre>
                )}
              </div>
            ) : (
              /* Visual Editor */
              <div className="flex-1 p-6 overflow-auto space-y-6">
                {policyType === 'network' && policy ? (
                  /* Network Policy Visual Editor */
                  <>
                {/* Metadata Section */}
                <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                  <h3 className="text-sm font-semibold text-primary mb-3">Policy Metadata</h3>
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs text-tertiary mb-1">Name</label>
                      <input
                        type="text"
                        value={policy.metadata.name}
                        onChange={(e) =>
                          setPolicy({
                            ...policy,
                            metadata: { ...policy.metadata, name: e.target.value },
                          })
                        }
                        className="w-full bg-hubble-card text-primary px-3 py-2 rounded border border-hubble-border
                                   focus:outline-none focus:ring-2 focus:ring-hubble-accent focus:border-transparent text-sm"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-tertiary mb-1">Namespace</label>
                      <input
                        type="text"
                        value={policy.metadata.namespace}
                        onChange={(e) =>
                          setPolicy({
                            ...policy,
                            metadata: { ...policy.metadata, namespace: e.target.value },
                          })
                        }
                        className="w-full bg-hubble-card text-primary px-3 py-2 rounded border border-hubble-border
                                   focus:outline-none focus:ring-2 focus:ring-hubble-accent focus:border-transparent text-sm"
                      />
                    </div>
                  </div>
                </div>

                {/* Ingress Rules */}
                <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                  <div className="flex items-center justify-between mb-3">
                    <button
                      onClick={() => setIsIngressExpanded(!isIngressExpanded)}
                      className="flex items-center gap-2 text-sm font-semibold text-primary hover:text-hubble-accent transition-colors"
                    >
                      {isIngressExpanded ? (
                        <ChevronDown className="w-4 h-4 text-hubble-success" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-hubble-success" />
                      )}
                      Ingress Rules
                      {policy.spec.ingress && ` (${policy.spec.ingress.length})`}
                    </button>
                    {isIngressExpanded && (
                      <button
                        onClick={addIngressRule}
                        className="px-3 py-1.5 text-xs bg-hubble-success text-white rounded-lg hover:bg-hubble-success-hover
                                   transition-colors flex items-center gap-1"
                      >
                        <Plus className="w-3 h-3" />
                        Add Rule
                      </button>
                    )}
                  </div>
                  {isIngressExpanded && (
                    <div className="space-y-3">
                    {policy.spec.ingress && policy.spec.ingress.length > 0 ? (
                      policy.spec.ingress.map((rule, index) => (
                        <div key={rule.id} className="bg-hubble-card p-3 rounded-lg border border-hubble-border">
                          <div className="flex items-center justify-between mb-2">
                            <span className="text-xs font-medium text-secondary">Rule {index + 1}</span>
                            <button
                              onClick={() => removeIngressRule(rule.id)}
                              className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                              title="Remove rule"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          </div>
                          <div className="space-y-3">
                            <RuleComments comments={rule.comments} />
                            <div>
                              <div className="flex items-center justify-between mb-2">
                                <label className="text-xs font-medium text-secondary">From (Sources)</label>
                                <button
                                  onClick={() => addPeerToRule(rule.id, 'ingress')}
                                  className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                >
                                  <Plus className="w-3 h-3" />
                                  Add Source
                                </button>
                              </div>
                              <div className="space-y-2">
                                {rule.peers.length > 0 ? (
                                  rule.peers.map((peer, peerIndex) => (
                                    <div key={peerIndex} className="bg-hubble-dark p-3 rounded border border-hubble-border space-y-2">
                                      {/* Peer Type Selector */}
                                      <div className="flex items-center gap-2">
                                        <span className="text-xs text-tertiary min-w-[60px]">Scope:</span>
                                        <select
                                          value={
                                            peer.ipBlock
                                              ? 'external'
                                              : peer.podSelector && !peer.namespaceSelector
                                              ? 'inNamespace'
                                              : 'inCluster'
                                          }
                                          onChange={(e) => changePeerType(rule.id, peerIndex, e.target.value as 'external' | 'inNamespace' | 'inCluster', 'ingress')}
                                          className="bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                        >
                                          <option value="external">{ipBlockScope(rule.comments).label}</option>
                                          <option value="inNamespace">In Namespace (Same Namespace)</option>
                                          <option value="inCluster">In Cluster (Any Namespace)</option>
                                        </select>
                                      </div>

                                      {/* IP Block Editor */}
                                      {peer.ipBlock && (
                                        <div className="flex items-center gap-2">
                                          <span className="text-xs text-tertiary min-w-[60px]">CIDR:</span>
                                          <input
                                            type="text"
                                            value={peer.ipBlock.cidr}
                                            onChange={(e) => updatePeerCIDR(rule.id, peerIndex, e.target.value, 'ingress')}
                                            aria-invalid={cidrFieldProps(peer.ipBlock.cidr)['aria-invalid']}
                                            title={cidrFieldProps(peer.ipBlock.cidr).title}
                                            className={`flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border ${cidrFieldProps(peer.ipBlock.cidr).border}
                                                       focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono`}
                                            placeholder="0.0.0.0/0 or 10.0.0.0/8"
                                          />
                                        </div>
                                      )}

                                      {/* In Namespace: Pod Selector Only */}
                                      {peer.podSelector && !peer.namespaceSelector && (
                                        <div className="space-y-2">
                                          <div>
                                            <div className="flex items-center justify-between mb-1">
                                              <span className="text-xs font-medium text-secondary">Pod Labels (Same Namespace)</span>
                                            </div>
                                            {/* Show existing labels */}
                                            {Object.keys(peer.podSelector.matchLabels).length === 0 && <EmptySelectorBadge text="all pods in the namespace" />}
                                            {Object.entries(peer.podSelector.matchLabels).length > 0 && (
                                              <div className="flex flex-wrap gap-1 mb-2">
                                                {Object.entries(peer.podSelector.matchLabels).map(([key, value]) => (
                                                  <div key={key} className="flex items-center gap-1 bg-hubble-success/20 text-hubble-success px-2 py-1 rounded text-xs">
                                                    <span className="font-mono">{key}={value}</span>
                                                    <button
                                                      onClick={() => removeLabelFromPeer(rule.id, peerIndex, 'podSelector', key, 'ingress')}
                                                      className="hover:text-hubble-error-hover transition-colors"
                                                      title="Remove label"
                                                    >
                                                      <X className="w-3 h-3" />
                                                    </button>
                                                  </div>
                                                ))}
                                              </div>
                                            )}
                                            {/* Add new label inputs */}
                                            <div className="flex items-center gap-2">
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-podSelector`]?.key || ''}
                                                onChange={(e) => setLabelInputs({
                                                  ...labelInputs,
                                                  [`${rule.id}-${peerIndex}-podSelector`]: {
                                                    ...labelInputs[`${rule.id}-${peerIndex}-podSelector`],
                                                    key: e.target.value
                                                  }
                                                })}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="app"
                                              />
                                              <span className="text-xs text-tertiary">=</span>
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-podSelector`]?.value || ''}
                                                onChange={(e) => setLabelInputs({
                                                  ...labelInputs,
                                                  [`${rule.id}-${peerIndex}-podSelector`]: {
                                                    ...labelInputs[`${rule.id}-${peerIndex}-podSelector`],
                                                    value: e.target.value
                                                  }
                                                })}
                                                onKeyDown={(e) => {
                                                  if (e.key === 'Enter') {
                                                    const input = labelInputs[`${rule.id}-${peerIndex}-podSelector`];
                                                    if (input?.key) {
                                                      addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'ingress');
                                                      setLabelInputs({
                                                        ...labelInputs,
                                                        [`${rule.id}-${peerIndex}-podSelector`]: { key: '', value: '' }
                                                      });
                                                    }
                                                  }
                                                }}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="nginx"
                                              />
                                              <button
                                                onClick={() => {
                                                  const input = labelInputs[`${rule.id}-${peerIndex}-podSelector`];
                                                  if (input?.key) {
                                                    addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'ingress');
                                                    setLabelInputs({
                                                      ...labelInputs,
                                                      [`${rule.id}-${peerIndex}-podSelector`]: { key: '', value: '' }
                                                    });
                                                  }
                                                }}
                                                className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                                              >
                                                <Plus className="w-3 h-3" />
                                              </button>
                                            </div>
                                          </div>
                                        </div>
                                      )}

                                      {/* In Cluster: Namespace Selector + Optional Pod Selector */}
                                      {peer.namespaceSelector && (
                                        <div className="space-y-2">
                                          {/* Namespace Selector */}
                                          <div>
                                            <div className="flex items-center justify-between mb-1">
                                              <span className="text-xs font-medium text-secondary">Namespace Labels</span>
                                              <span className="text-xs text-tertiary italic">Leave empty to match all namespaces</span>
                                            </div>
                                            {/* Show existing labels */}
                                            {Object.keys(peer.namespaceSelector.matchLabels).length === 0 && <EmptySelectorBadge text="matches every namespace" />}
                                            {Object.entries(peer.namespaceSelector.matchLabels).length > 0 && (
                                              <div className="flex flex-wrap gap-1 mb-2">
                                                {Object.entries(peer.namespaceSelector.matchLabels).map(([key, value]) => (
                                                  <div key={key} className="flex items-center gap-1 bg-hubble-accent/20 text-hubble-accent px-2 py-1 rounded text-xs">
                                                    <span className="font-mono">{key}={value}</span>
                                                    <button
                                                      onClick={() => removeLabelFromPeer(rule.id, peerIndex, 'namespaceSelector', key, 'ingress')}
                                                      className="hover:text-hubble-error-hover transition-colors"
                                                      title="Remove label"
                                                    >
                                                      <X className="w-3 h-3" />
                                                    </button>
                                                  </div>
                                                ))}
                                              </div>
                                            )}
                                            {/* Add new label inputs */}
                                            <div className="flex items-center gap-2">
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-namespaceSelector`]?.key || ''}
                                                onChange={(e) => setLabelInputs({
                                                  ...labelInputs,
                                                  [`${rule.id}-${peerIndex}-namespaceSelector`]: {
                                                    ...labelInputs[`${rule.id}-${peerIndex}-namespaceSelector`],
                                                    key: e.target.value
                                                  }
                                                })}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="kubernetes.io/metadata.name"
                                              />
                                              <span className="text-xs text-tertiary">=</span>
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-namespaceSelector`]?.value || ''}
                                                onChange={(e) => setLabelInputs({
                                                  ...labelInputs,
                                                  [`${rule.id}-${peerIndex}-namespaceSelector`]: {
                                                    ...labelInputs[`${rule.id}-${peerIndex}-namespaceSelector`],
                                                    value: e.target.value
                                                  }
                                                })}
                                                onKeyDown={(e) => {
                                                  if (e.key === 'Enter') {
                                                    const input = labelInputs[`${rule.id}-${peerIndex}-namespaceSelector`];
                                                    if (input?.key) {
                                                      addLabelToPeer(rule.id, peerIndex, 'namespaceSelector', input.key, input.value || '', 'ingress');
                                                      setLabelInputs({
                                                        ...labelInputs,
                                                        [`${rule.id}-${peerIndex}-namespaceSelector`]: { key: '', value: '' }
                                                      });
                                                    }
                                                  }
                                                }}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="production"
                                              />
                                              <button
                                                onClick={() => {
                                                  const input = labelInputs[`${rule.id}-${peerIndex}-namespaceSelector`];
                                                  if (input?.key) {
                                                    addLabelToPeer(rule.id, peerIndex, 'namespaceSelector', input.key, input.value || '', 'ingress');
                                                    setLabelInputs({
                                                      ...labelInputs,
                                                      [`${rule.id}-${peerIndex}-namespaceSelector`]: { key: '', value: '' }
                                                    });
                                                  }
                                                }}
                                                className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                                              >
                                                <Plus className="w-3 h-3" />
                                              </button>
                                            </div>
                                          </div>

                                          {/* Pod Selector (optional, to narrow down which pods) */}
                                          {peer.podSelector && (
                                            <div>
                                              <div className="flex items-center justify-between mb-1">
                                                <span className="text-xs font-medium text-secondary">Pod Labels (Optional)</span>
                                                <button
                                                  onClick={() => togglePodSelector(rule.id, peerIndex, 'ingress')}
                                                  className="text-xs text-hubble-error hover:text-hubble-error-hover"
                                                >
                                                  Remove
                                                </button>
                                              </div>
                                              <span className="text-xs text-tertiary italic block mb-2">Leave empty to match all pods in namespace</span>
                                              {/* Show existing labels */}
                                              {Object.keys(peer.podSelector.matchLabels).length === 0 && <EmptySelectorBadge text="all pods in the selected namespaces" />}
                                              {Object.entries(peer.podSelector.matchLabels).length > 0 && (
                                                <div className="flex flex-wrap gap-1 mb-2">
                                                  {Object.entries(peer.podSelector.matchLabels).map(([key, value]) => (
                                                    <div key={key} className="flex items-center gap-1 bg-hubble-success/20 text-hubble-success px-2 py-1 rounded text-xs">
                                                      <span className="font-mono">{key}={value}</span>
                                                      <button
                                                        onClick={() => removeLabelFromPeer(rule.id, peerIndex, 'podSelector', key, 'ingress')}
                                                        className="hover:text-hubble-error-hover transition-colors"
                                                        title="Remove label"
                                                      >
                                                        <X className="w-3 h-3" />
                                                      </button>
                                                    </div>
                                                  ))}
                                                </div>
                                              )}
                                              {/* Add new label inputs */}
                                              <div className="flex items-center gap-2">
                                                <input
                                                  type="text"
                                                  value={labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster`]?.key || ''}
                                                  onChange={(e) => setLabelInputs({
                                                    ...labelInputs,
                                                    [`${rule.id}-${peerIndex}-podSelector-incluster`]: {
                                                      ...labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster`],
                                                      key: e.target.value
                                                    }
                                                  })}
                                                  className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                             focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                  placeholder="app"
                                                />
                                                <span className="text-xs text-tertiary">=</span>
                                                <input
                                                  type="text"
                                                  value={labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster`]?.value || ''}
                                                  onChange={(e) => setLabelInputs({
                                                    ...labelInputs,
                                                    [`${rule.id}-${peerIndex}-podSelector-incluster`]: {
                                                      ...labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster`],
                                                      value: e.target.value
                                                    }
                                                  })}
                                                  onKeyDown={(e) => {
                                                    if (e.key === 'Enter') {
                                                      const input = labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster`];
                                                      if (input?.key) {
                                                        addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'ingress');
                                                        setLabelInputs({
                                                          ...labelInputs,
                                                          [`${rule.id}-${peerIndex}-podSelector-incluster`]: { key: '', value: '' }
                                                        });
                                                      }
                                                    }
                                                  }}
                                                  className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                             focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                  placeholder="nginx"
                                                />
                                                <button
                                                  onClick={() => {
                                                    const input = labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster`];
                                                    if (input?.key) {
                                                      addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'ingress');
                                                      setLabelInputs({
                                                        ...labelInputs,
                                                        [`${rule.id}-${peerIndex}-podSelector-incluster`]: { key: '', value: '' }
                                                      });
                                                    }
                                                  }}
                                                  className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                                                >
                                                  <Plus className="w-3 h-3" />
                                                </button>
                                              </div>
                                            </div>
                                          )}

                                          {/* Add Pod Selector button */}
                                          {!peer.podSelector && (
                                            <button
                                              onClick={() => togglePodSelector(rule.id, peerIndex, 'ingress')}
                                              className="text-xs text-hubble-accent hover:text-hubble-accent-hover"
                                            >
                                              + Add Pod Selector (Optional)
                                            </button>
                                          )}
                                        </div>
                                      )}


                                      {/* Remove button */}
                                      <div className="flex justify-end">
                                        <button
                                          onClick={() => removePeerFromRule(rule.id, peerIndex, 'ingress')}
                                          className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                          title="Remove source"
                                        >
                                          <Trash2 className="w-3 h-3" />
                                        </button>
                                      </div>
                                    </div>
                                  ))
                                ) : (
                                  <PeerlessRuleNotice missing="sources" add="a source" />
                                )}
                              </div>
                            </div>
                            <div>
                              <div className="flex items-center justify-between mb-2">
                                <label className="text-xs font-medium text-secondary">Ports</label>
                                <button
                                  onClick={() => addPortToRule(rule.id, 'ingress')}
                                  className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                >
                                  <Plus className="w-3 h-3" />
                                  Add Port
                                </button>
                              </div>
                              <div className="space-y-2">
                                {rule.ports.length > 0 ? (
                                  rule.ports.map((port, portIndex) => (
                                    <div key={portIndex} className="bg-hubble-dark p-2 rounded border border-hubble-border">
                                      <div className="flex items-center gap-2">
                                        <select
                                          value={port.protocol}
                                          onChange={(e) => updatePort(rule.id, portIndex, 'protocol', e.target.value, 'ingress')}
                                          className="bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                        >
                                          <option value="TCP">TCP</option>
                                          <option value="UDP">UDP</option>
                                          <option value="SCTP">SCTP</option>
                                        </select>
                                        <span className="text-xs text-tertiary">/</span>
                                        <input
                                          type="text"
                                          value={port.port}
                                          onChange={(e) => updatePort(rule.id, portIndex, 'port', e.target.value, 'ingress')}
                                          aria-invalid={!isValidPolicyPort(port.port)}
                                          title={isValidPolicyPort(port.port) ? undefined : 'A number from 1 to 65535 or a named port'}
                                          className={`w-24 bg-hubble-card text-secondary px-2 py-1 rounded border
                                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono ${
                                                       isValidPolicyPort(port.port) ? 'border-hubble-border' : 'border-hubble-error'
                                                     }`}
                                          placeholder="80 or http"
                                        />
                                        <button
                                          onClick={() => removePortFromRule(rule.id, portIndex, 'ingress')}
                                          className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors ml-auto"
                                          title="Remove port"
                                        >
                                          <Trash2 className="w-3 h-3" />
                                        </button>
                                      </div>
                                    </div>
                                  ))
                                ) : (
                                  <AllPortsNote />
                                )}
                              </div>
                            </div>
                          </div>
                        </div>
                      ))
                    ) : (
                      <p className="text-xs text-tertiary text-center py-4">
                        No ingress rules defined. Click "Add Rule" to create one.
                      </p>
                    )}
                    </div>
                  )}
                </div>

                {/* Egress Rules */}
                <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                  <div className="flex items-center justify-between mb-3">
                    <button
                      onClick={() => setIsEgressExpanded(!isEgressExpanded)}
                      className="flex items-center gap-2 text-sm font-semibold text-primary hover:text-hubble-accent transition-colors"
                    >
                      {isEgressExpanded ? (
                        <ChevronDown className="w-4 h-4 text-hubble-warning" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-hubble-warning" />
                      )}
                      Egress Rules
                      {policy.spec.egress && ` (${policy.spec.egress.length})`}
                    </button>
                    {isEgressExpanded && (
                      <button
                        onClick={addEgressRule}
                        className="px-3 py-1.5 text-xs bg-hubble-warning text-white rounded-lg hover:bg-orange-600
                                   transition-colors flex items-center gap-1"
                      >
                        <Plus className="w-3 h-3" />
                        Add Rule
                      </button>
                    )}
                  </div>
                  {isEgressExpanded && (
                    <div className="space-y-3">
                    {policy.spec.egress && policy.spec.egress.length > 0 ? (
                      policy.spec.egress.map((rule, index) => (
                        <div key={rule.id} className="bg-hubble-card p-3 rounded-lg border border-hubble-border">
                          <div className="flex items-center justify-between mb-2">
                            <span className="text-xs font-medium text-secondary">Rule {index + 1}</span>
                            <button
                              onClick={() => removeEgressRule(rule.id)}
                              className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                              title="Remove rule"
                            >
                              <Trash2 className="w-3 h-3" />
                            </button>
                          </div>
                          <div className="space-y-3">
                            <RuleComments comments={rule.comments} />
                            <div>
                              <div className="flex items-center justify-between mb-2">
                                <label className="text-xs font-medium text-secondary">To (Destinations)</label>
                                <button
                                  onClick={() => addPeerToRule(rule.id, 'egress')}
                                  className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                >
                                  <Plus className="w-3 h-3" />
                                  Add Destination
                                </button>
                              </div>
                              <div className="space-y-2">
                                {rule.peers.length > 0 ? (
                                  rule.peers.map((peer, peerIndex) => (
                                    <div key={peerIndex} className="bg-hubble-dark p-3 rounded border border-hubble-border space-y-2">
                                      {/* Peer Type Selector */}
                                      <div className="flex items-center gap-2">
                                        <span className="text-xs text-tertiary min-w-[60px]">Scope:</span>
                                        <select
                                          value={
                                            peer.ipBlock
                                              ? 'external'
                                              : peer.podSelector && !peer.namespaceSelector
                                              ? 'inNamespace'
                                              : 'inCluster'
                                          }
                                          onChange={(e) => changePeerType(rule.id, peerIndex, e.target.value as 'external' | 'inNamespace' | 'inCluster', 'egress')}
                                          className="bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                        >
                                          <option value="external">{ipBlockScope(rule.comments).label}</option>
                                          <option value="inNamespace">In Namespace (Same Namespace)</option>
                                          <option value="inCluster">In Cluster (Any Namespace)</option>
                                        </select>
                                      </div>

                                      {/* External: IP Block Editor */}
                                      {peer.ipBlock && (
                                        <div className="space-y-2">
                                          <div className="flex items-center gap-2">
                                            <span className="text-xs text-tertiary min-w-[60px]">CIDR:</span>
                                            <input
                                              type="text"
                                              value={peer.ipBlock.cidr}
                                              onChange={(e) => updatePeerCIDR(rule.id, peerIndex, e.target.value, 'egress')}
                                              aria-invalid={cidrFieldProps(peer.ipBlock.cidr)['aria-invalid']}
                                              title={cidrFieldProps(peer.ipBlock.cidr).title}
                                              className={`flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border ${cidrFieldProps(peer.ipBlock.cidr).border}
                                                         focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono`}
                                              placeholder="0.0.0.0/0 or 10.0.0.0/8"
                                            />
                                          </div>
                                          {ipBlockScope(rule.comments).hint && (
                                            <p className="text-xs text-tertiary italic">
                                              {ipBlockScope(rule.comments).hint}
                                            </p>
                                          )}
                                        </div>
                                      )}

                                      {/* In Namespace: Pod Selector Only */}
                                      {peer.podSelector && !peer.namespaceSelector && (
                                        <div className="space-y-2">
                                          <div>
                                            <div className="flex items-center justify-between mb-1">
                                              <span className="text-xs font-medium text-secondary">Pod Labels (Same Namespace)</span>
                                            </div>
                                            {/* Show existing labels as chips */}
                                            {Object.keys(peer.podSelector.matchLabels).length === 0 && <EmptySelectorBadge text="all pods in the namespace" />}
                                            {Object.entries(peer.podSelector.matchLabels).length > 0 && (
                                              <div className="flex flex-wrap gap-1 mb-2">
                                                {Object.entries(peer.podSelector.matchLabels).map(([key, value]) => (
                                                  <div key={key} className="flex items-center gap-1 bg-hubble-success/20 text-hubble-success px-2 py-1 rounded text-xs">
                                                    <span className="font-mono">{key}={value}</span>
                                                    <button
                                                      onClick={() => removeLabelFromPeer(rule.id, peerIndex, 'podSelector', key, 'egress')}
                                                      className="hover:text-hubble-error-hover transition-colors"
                                                      title="Remove label"
                                                    >
                                                      <X className="w-3 h-3" />
                                                    </button>
                                                  </div>
                                                ))}
                                              </div>
                                            )}
                                            <span className="text-xs text-tertiary italic block mb-2">
                                              Leave empty to match all pods in the same namespace
                                            </span>
                                            {/* Add new label inputs */}
                                            <div className="flex items-center gap-2">
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-podSelector-egress`]?.key || ''}
                                                onChange={(e) => {
                                                  const currentInputs = labelInputs[`${rule.id}-${peerIndex}-podSelector-egress`] || { key: '', value: '' };
                                                  setLabelInputs({
                                                    ...labelInputs,
                                                    [`${rule.id}-${peerIndex}-podSelector-egress`]: {
                                                      ...currentInputs,
                                                      key: e.target.value
                                                    }
                                                  });
                                                }}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="app"
                                              />
                                              <span className="text-xs text-tertiary">=</span>
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-podSelector-egress`]?.value || ''}
                                                onChange={(e) => {
                                                  const currentInputs = labelInputs[`${rule.id}-${peerIndex}-podSelector-egress`] || { key: '', value: '' };
                                                  setLabelInputs({
                                                    ...labelInputs,
                                                    [`${rule.id}-${peerIndex}-podSelector-egress`]: {
                                                      ...currentInputs,
                                                      value: e.target.value
                                                    }
                                                  });
                                                }}
                                                onKeyDown={(e) => {
                                                  if (e.key === 'Enter') {
                                                    const input = labelInputs[`${rule.id}-${peerIndex}-podSelector-egress`];
                                                    if (input?.key) {
                                                      addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'egress');
                                                      setLabelInputs({
                                                        ...labelInputs,
                                                        [`${rule.id}-${peerIndex}-podSelector-egress`]: { key: '', value: '' }
                                                      });
                                                    }
                                                  }
                                                }}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="nginx"
                                              />
                                              <button
                                                onClick={() => {
                                                  const input = labelInputs[`${rule.id}-${peerIndex}-podSelector-egress`];
                                                  if (input?.key) {
                                                    addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'egress');
                                                    setLabelInputs({
                                                      ...labelInputs,
                                                      [`${rule.id}-${peerIndex}-podSelector-egress`]: { key: '', value: '' }
                                                    });
                                                  }
                                                }}
                                                className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                                                title="Add label"
                                              >
                                                <Plus className="w-3 h-3" />
                                              </button>
                                            </div>
                                          </div>
                                        </div>
                                      )}

                                      {/* In Cluster: Namespace Selector + Optional Pod Selector */}
                                      {peer.namespaceSelector && (
                                        <div className="space-y-2">
                                          {/* Namespace Selector */}
                                          <div>
                                            <div className="flex items-center justify-between mb-1">
                                              <span className="text-xs font-medium text-secondary">Namespace Labels</span>
                                              <span className="text-xs text-tertiary italic">Leave empty to match all namespaces</span>
                                            </div>
                                            {/* Show existing namespace labels as chips */}
                                            {Object.keys(peer.namespaceSelector.matchLabels).length === 0 && <EmptySelectorBadge text="matches every namespace" />}
                                            {Object.entries(peer.namespaceSelector.matchLabels).length > 0 && (
                                              <div className="flex flex-wrap gap-1 mb-2">
                                                {Object.entries(peer.namespaceSelector.matchLabels).map(([key, value]) => (
                                                  <div key={key} className="flex items-center gap-1 bg-hubble-accent/20 text-hubble-accent px-2 py-1 rounded text-xs">
                                                    <span className="font-mono">{key}={value}</span>
                                                    <button
                                                      onClick={() => removeLabelFromPeer(rule.id, peerIndex, 'namespaceSelector', key, 'egress')}
                                                      className="hover:text-hubble-error-hover transition-colors"
                                                      title="Remove label"
                                                    >
                                                      <X className="w-3 h-3" />
                                                    </button>
                                                  </div>
                                                ))}
                                              </div>
                                            )}
                                            {/* Add new namespace label inputs */}
                                            <div className="flex items-center gap-2">
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-namespaceSelector-egress`]?.key || ''}
                                                onChange={(e) => {
                                                  const currentInputs = labelInputs[`${rule.id}-${peerIndex}-namespaceSelector-egress`] || { key: '', value: '' };
                                                  setLabelInputs({
                                                    ...labelInputs,
                                                    [`${rule.id}-${peerIndex}-namespaceSelector-egress`]: {
                                                      ...currentInputs,
                                                      key: e.target.value
                                                    }
                                                  });
                                                }}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="env"
                                              />
                                              <span className="text-xs text-tertiary">=</span>
                                              <input
                                                type="text"
                                                value={labelInputs[`${rule.id}-${peerIndex}-namespaceSelector-egress`]?.value || ''}
                                                onChange={(e) => {
                                                  const currentInputs = labelInputs[`${rule.id}-${peerIndex}-namespaceSelector-egress`] || { key: '', value: '' };
                                                  setLabelInputs({
                                                    ...labelInputs,
                                                    [`${rule.id}-${peerIndex}-namespaceSelector-egress`]: {
                                                      ...currentInputs,
                                                      value: e.target.value
                                                    }
                                                  });
                                                }}
                                                onKeyDown={(e) => {
                                                  if (e.key === 'Enter') {
                                                    const input = labelInputs[`${rule.id}-${peerIndex}-namespaceSelector-egress`];
                                                    if (input?.key) {
                                                      addLabelToPeer(rule.id, peerIndex, 'namespaceSelector', input.key, input.value || '', 'egress');
                                                      setLabelInputs({
                                                        ...labelInputs,
                                                        [`${rule.id}-${peerIndex}-namespaceSelector-egress`]: { key: '', value: '' }
                                                      });
                                                    }
                                                  }
                                                }}
                                                className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                placeholder="production"
                                              />
                                              <button
                                                onClick={() => {
                                                  const input = labelInputs[`${rule.id}-${peerIndex}-namespaceSelector-egress`];
                                                  if (input?.key) {
                                                    addLabelToPeer(rule.id, peerIndex, 'namespaceSelector', input.key, input.value || '', 'egress');
                                                    setLabelInputs({
                                                      ...labelInputs,
                                                      [`${rule.id}-${peerIndex}-namespaceSelector-egress`]: { key: '', value: '' }
                                                    });
                                                  }
                                                }}
                                                className="px-2 py-1 bg-hubble-accent text-white rounded text-xs hover:bg-hubble-accent-hover transition-colors"
                                                title="Add namespace label"
                                              >
                                                <Plus className="w-3 h-3" />
                                              </button>
                                            </div>
                                          </div>

                                          {/* Pod Selector (optional, to narrow down which pods) */}
                                          {peer.podSelector && (
                                            <div>
                                              <div className="flex items-center justify-between mb-1">
                                                <span className="text-xs font-medium text-secondary">Pod Labels (Optional)</span>
                                                <button
                                                  onClick={() => togglePodSelector(rule.id, peerIndex, 'egress')}
                                                  className="text-xs text-hubble-error hover:text-hubble-error-hover"
                                                >
                                                  Remove
                                                </button>
                                              </div>
                                              <span className="text-xs text-tertiary italic block mb-2">
                                                Leave empty to match all pods in namespace
                                              </span>
                                              {/* Show existing pod labels as chips */}
                                              {Object.keys(peer.podSelector.matchLabels).length === 0 && <EmptySelectorBadge text="all pods in the selected namespaces" />}
                                              {Object.entries(peer.podSelector.matchLabels).length > 0 && (
                                                <div className="flex flex-wrap gap-1 mb-2">
                                                  {Object.entries(peer.podSelector.matchLabels).map(([key, value]) => (
                                                    <div key={key} className="flex items-center gap-1 bg-hubble-success/20 text-hubble-success px-2 py-1 rounded text-xs">
                                                      <span className="font-mono">{key}={value}</span>
                                                      <button
                                                        onClick={() => removeLabelFromPeer(rule.id, peerIndex, 'podSelector', key, 'egress')}
                                                        className="hover:text-hubble-error-hover transition-colors"
                                                        title="Remove label"
                                                      >
                                                        <X className="w-3 h-3" />
                                                      </button>
                                                    </div>
                                                  ))}
                                                </div>
                                              )}
                                              {/* Add new pod label inputs */}
                                              <div className="flex items-center gap-2">
                                                <input
                                                  type="text"
                                                  value={labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster-egress`]?.key || ''}
                                                  onChange={(e) => {
                                                    const currentInputs = labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster-egress`] || { key: '', value: '' };
                                                    setLabelInputs({
                                                      ...labelInputs,
                                                      [`${rule.id}-${peerIndex}-podSelector-incluster-egress`]: {
                                                        ...currentInputs,
                                                        key: e.target.value
                                                      }
                                                    });
                                                  }}
                                                  className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                             focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                  placeholder="app"
                                                />
                                                <span className="text-xs text-tertiary">=</span>
                                                <input
                                                  type="text"
                                                  value={labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster-egress`]?.value || ''}
                                                  onChange={(e) => {
                                                    const currentInputs = labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster-egress`] || { key: '', value: '' };
                                                    setLabelInputs({
                                                      ...labelInputs,
                                                      [`${rule.id}-${peerIndex}-podSelector-incluster-egress`]: {
                                                        ...currentInputs,
                                                        value: e.target.value
                                                      }
                                                    });
                                                  }}
                                                  onKeyDown={(e) => {
                                                    if (e.key === 'Enter') {
                                                      const input = labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster-egress`];
                                                      if (input?.key) {
                                                        addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'egress');
                                                        setLabelInputs({
                                                          ...labelInputs,
                                                          [`${rule.id}-${peerIndex}-podSelector-incluster-egress`]: { key: '', value: '' }
                                                        });
                                                      }
                                                    }
                                                  }}
                                                  className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                             focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                                  placeholder="nginx"
                                                />
                                                <button
                                                  onClick={() => {
                                                    const input = labelInputs[`${rule.id}-${peerIndex}-podSelector-incluster-egress`];
                                                    if (input?.key) {
                                                      addLabelToPeer(rule.id, peerIndex, 'podSelector', input.key, input.value || '', 'egress');
                                                      setLabelInputs({
                                                        ...labelInputs,
                                                        [`${rule.id}-${peerIndex}-podSelector-incluster-egress`]: { key: '', value: '' }
                                                      });
                                                    }
                                                  }}
                                                  className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                                                  title="Add pod label"
                                                >
                                                  <Plus className="w-3 h-3" />
                                                </button>
                                              </div>
                                            </div>
                                          )}

                                          {/* Add Pod Selector button */}
                                          {!peer.podSelector && (
                                            <button
                                              onClick={() => togglePodSelector(rule.id, peerIndex, 'egress')}
                                              className="text-xs text-hubble-accent hover:text-hubble-accent-hover"
                                            >
                                              + Add Pod Selector (Optional)
                                            </button>
                                          )}
                                        </div>
                                      )}

                                      {/* Remove button */}
                                      <div className="flex justify-end">
                                        <button
                                          onClick={() => removePeerFromRule(rule.id, peerIndex, 'egress')}
                                          className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                          title="Remove destination"
                                        >
                                          <Trash2 className="w-3 h-3" />
                                        </button>
                                      </div>
                                    </div>
                                  ))
                                ) : (
                                  <PeerlessRuleNotice missing="destinations" add="a destination" />
                                )}
                              </div>
                            </div>
                            <div>
                              <div className="flex items-center justify-between mb-2">
                                <label className="text-xs font-medium text-secondary">Ports</label>
                                <button
                                  onClick={() => addPortToRule(rule.id, 'egress')}
                                  className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                >
                                  <Plus className="w-3 h-3" />
                                  Add Port
                                </button>
                              </div>
                              <div className="space-y-2">
                                {rule.ports.length > 0 ? (
                                  rule.ports.map((port, portIndex) => (
                                    <div key={portIndex} className="bg-hubble-dark p-2 rounded border border-hubble-border">
                                      <div className="flex items-center gap-2">
                                        <select
                                          value={port.protocol}
                                          onChange={(e) => updatePort(rule.id, portIndex, 'protocol', e.target.value, 'egress')}
                                          className="bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                        >
                                          <option value="TCP">TCP</option>
                                          <option value="UDP">UDP</option>
                                          <option value="SCTP">SCTP</option>
                                        </select>
                                        <span className="text-xs text-tertiary">/</span>
                                        <input
                                          type="text"
                                          value={port.port}
                                          onChange={(e) => updatePort(rule.id, portIndex, 'port', e.target.value, 'egress')}
                                          aria-invalid={!isValidPolicyPort(port.port)}
                                          title={isValidPolicyPort(port.port) ? undefined : 'A number from 1 to 65535 or a named port'}
                                          className={`w-24 bg-hubble-card text-secondary px-2 py-1 rounded border
                                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono ${
                                                       isValidPolicyPort(port.port) ? 'border-hubble-border' : 'border-hubble-error'
                                                     }`}
                                          placeholder="80 or http"
                                        />
                                        <button
                                          onClick={() => removePortFromRule(rule.id, portIndex, 'egress')}
                                          className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors ml-auto"
                                          title="Remove port"
                                        >
                                          <Trash2 className="w-3 h-3" />
                                        </button>
                                      </div>
                                    </div>
                                  ))
                                ) : (
                                  <AllPortsNote />
                                )}
                              </div>
                            </div>
                          </div>
                        </div>
                      ))
                    ) : (
                      <p className="text-xs text-tertiary text-center py-4">
                        No egress rules defined. Click "Add Rule" to create one.
                      </p>
                    )}
                    </div>
                  )}
                </div>
                  </>
                ) : policyType === 'cilium' && ciliumPolicy ? (
                  /* Cilium Policy Visual Editor */
                  <>
                    {/* Metadata */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <h3 className="text-sm font-semibold text-primary mb-3">Policy Metadata</h3>
                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <label className="block text-xs text-tertiary mb-1">Name</label>
                          <input
                            type="text"
                            value={ciliumPolicy.metadata.name}
                            onChange={(e) =>
                              setCiliumPolicy({
                                ...ciliumPolicy,
                                metadata: { ...ciliumPolicy.metadata, name: e.target.value },
                              })
                            }
                            className="w-full bg-hubble-card text-primary px-3 py-2 rounded border border-hubble-border
                                       focus:outline-none focus:ring-2 focus:ring-hubble-accent focus:border-transparent text-sm"
                          />
                        </div>
                        <div>
                          <label className="block text-xs text-tertiary mb-1">Namespace</label>
                          <input
                            type="text"
                            value={ciliumPolicy.metadata.namespace}
                            onChange={(e) =>
                              setCiliumPolicy({
                                ...ciliumPolicy,
                                metadata: { ...ciliumPolicy.metadata, namespace: e.target.value },
                              })
                            }
                            className="w-full bg-hubble-card text-primary px-3 py-2 rounded border border-hubble-border
                                       focus:outline-none focus:ring-2 focus:ring-hubble-accent focus:border-transparent text-sm"
                          />
                        </div>
                      </div>
                    </div>

                    {/* Endpoint Selector */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <h3 className="text-sm font-semibold text-primary mb-3">Endpoint Selector</h3>
                      <p className="text-xs text-tertiary mb-3">Labels to select which pods this policy applies to</p>
                      <div className="flex flex-wrap gap-1 mb-2">
                        {Object.entries(ciliumPolicy.spec.endpointSelector.matchLabels).map(([key, value]) => (
                          <div key={key} className="flex items-center gap-1 bg-hubble-success/20 text-hubble-success px-2 py-1 rounded text-xs">
                            <span className="font-mono">{key}={value}</span>
                            <button
                              onClick={() => removeEndpointSelectorLabel(key)}
                              className="hover:text-hubble-error-hover transition-colors"
                            >
                              <X className="w-3 h-3" />
                            </button>
                          </div>
                        ))}
                      </div>
                      <div className="flex items-center gap-2">
                        <input
                          type="text"
                          value={ciliumLabelInputs['endpoint-key']?.key || ''}
                          onChange={(e) => setCiliumLabelInputs({
                            ...ciliumLabelInputs,
                            'endpoint-key': { ...ciliumLabelInputs['endpoint-key'], key: e.target.value }
                          })}
                          className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                          placeholder="app"
                        />
                        <span className="text-xs text-tertiary">=</span>
                        <input
                          type="text"
                          value={ciliumLabelInputs['endpoint-key']?.value || ''}
                          onChange={(e) => setCiliumLabelInputs({
                            ...ciliumLabelInputs,
                            'endpoint-key': { ...ciliumLabelInputs['endpoint-key'], value: e.target.value }
                          })}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                              const input = ciliumLabelInputs['endpoint-key'];
                              if (input?.key) {
                                updateEndpointSelectorLabel(input.key, input.value || '');
                                setCiliumLabelInputs({ ...ciliumLabelInputs, 'endpoint-key': { key: '', value: '' } });
                              }
                            }
                          }}
                          className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                     focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                          placeholder="nginx"
                        />
                        <button
                          onClick={() => {
                            const input = ciliumLabelInputs['endpoint-key'];
                            if (input?.key) {
                              updateEndpointSelectorLabel(input.key, input.value || '');
                              setCiliumLabelInputs({ ...ciliumLabelInputs, 'endpoint-key': { key: '', value: '' } });
                            }
                          }}
                          className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                        >
                          <Plus className="w-3 h-3" />
                        </button>
                      </div>
                    </div>

                    {/* Default Deny */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <h3 className="text-sm font-semibold text-primary mb-3">Default Deny</h3>
                      <div className="flex items-center gap-6">
                        <label className="flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={ciliumPolicy.spec.defaultDeny.ingress}
                            onChange={() => toggleDefaultDeny('ingress')}
                            className="rounded border-hubble-border text-hubble-accent focus:ring-hubble-accent"
                          />
                          <span className="text-xs text-secondary">Deny Ingress</span>
                        </label>
                        <label className="flex items-center gap-2 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={ciliumPolicy.spec.defaultDeny.egress}
                            onChange={() => toggleDefaultDeny('egress')}
                            className="rounded border-hubble-border text-hubble-accent focus:ring-hubble-accent"
                          />
                          <span className="text-xs text-secondary">Deny Egress</span>
                        </label>
                      </div>
                    </div>

                    {/* Cilium Ingress Rules */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <div className="flex items-center justify-between mb-3">
                        <button
                          onClick={() => setIsCiliumIngressExpanded(!isCiliumIngressExpanded)}
                          className="flex items-center gap-2 text-sm font-semibold text-primary hover:text-hubble-accent transition-colors"
                        >
                          {isCiliumIngressExpanded ? (
                            <ChevronDown className="w-4 h-4 text-hubble-success" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-hubble-success" />
                          )}
                          Ingress Rules
                          {ciliumPolicy.spec.ingress && ` (${ciliumPolicy.spec.ingress.length})`}
                        </button>
                        {isCiliumIngressExpanded && (
                          <button
                            onClick={addCiliumIngressRule}
                            className="px-3 py-1.5 text-xs bg-hubble-success text-white rounded-lg hover:bg-hubble-success-hover
                                       transition-colors flex items-center gap-1"
                          >
                            <Plus className="w-3 h-3" />
                            Add Rule
                          </button>
                        )}
                      </div>
                      {isCiliumIngressExpanded && (
                        <div className="space-y-3">
                          {ciliumPolicy.spec.ingress && ciliumPolicy.spec.ingress.length > 0 ? (
                            ciliumPolicy.spec.ingress.map((rule, index) => (
                              <div key={rule.id} className="bg-hubble-card p-3 rounded-lg border border-hubble-border">
                                <div className="flex items-center justify-between mb-2">
                                  <span className="text-xs font-medium text-secondary">Rule {index + 1}</span>
                                  <button
                                    onClick={() => removeCiliumIngressRule(rule.id)}
                                    className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                  >
                                    <Trash2 className="w-3 h-3" />
                                  </button>
                                </div>
                                <div className="space-y-3">
                                  <RuleComments comments={rule.comments} />
                                  {!ciliumRuleHasPeers(rule) && <PeerlessRuleNotice missing="peers" add="an endpoint or a CIDR" />}
                                  <EntitiesPeer label="From Entities" entities={rule.fromEntities} />
                                  {/* fromEndpoints */}
                                  <div>
                                    <div className="flex items-center justify-between mb-2">
                                      <label className="text-xs font-medium text-secondary">From Endpoints</label>
                                      <button
                                        onClick={() => addIngressEndpoint(rule.id)}
                                        className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                      >
                                        <Plus className="w-3 h-3" />
                                        Add Endpoint
                                      </button>
                                    </div>
                                    {rule.fromEndpoints && rule.fromEndpoints.length > 0 ? (
                                      rule.fromEndpoints.map((ep, epIndex) => (
                                        <div key={epIndex} className="bg-hubble-dark p-3 rounded border border-hubble-border space-y-2 mb-2">
                                          <div className="flex items-center justify-between">
                                            <span className="text-xs text-tertiary">matchLabels</span>
                                            <button
                                              onClick={() => removeIngressEndpoint(rule.id, epIndex)}
                                              className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                            >
                                              <Trash2 className="w-3 h-3" />
                                            </button>
                                          </div>
                                          {Object.entries(ep.matchLabels).length > 0 && (
                                            <div className="flex flex-wrap gap-1">
                                              {Object.entries(ep.matchLabels).map(([key, value]) => (
                                                <div
                                                  key={key}
                                                  title={key === CILIUM_NAMESPACE_LABEL ? 'Peer namespace — without it Cilium scopes the selector to this policy\'s namespace' : undefined}
                                                  className={`flex items-center gap-1 px-2 py-1 rounded text-xs ${
                                                    key === CILIUM_NAMESPACE_LABEL ? 'bg-hubble-accent/20 text-hubble-accent' : 'bg-hubble-success/20 text-hubble-success'
                                                  }`}
                                                >
                                                  <span className="font-mono">{key === CILIUM_NAMESPACE_LABEL ? `namespace: ${value}` : `${key}=${value}`}</span>
                                                  <button
                                                    onClick={() => removeLabelFromEndpoint(rule.id, epIndex, key, 'ingress')}
                                                    className="hover:text-hubble-error-hover transition-colors"
                                                  >
                                                    <X className="w-3 h-3" />
                                                  </button>
                                                </div>
                                              ))}
                                            </div>
                                          )}
                                          <div className="flex items-center gap-2">
                                            <input
                                              type="text"
                                              value={ciliumLabelInputs[`${rule.id}-${epIndex}-ingress-ep`]?.key || ''}
                                              onChange={(e) => setCiliumLabelInputs({
                                                ...ciliumLabelInputs,
                                                [`${rule.id}-${epIndex}-ingress-ep`]: {
                                                  ...ciliumLabelInputs[`${rule.id}-${epIndex}-ingress-ep`],
                                                  key: e.target.value
                                                }
                                              })}
                                              className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                         focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                              placeholder="app"
                                            />
                                            <span className="text-xs text-tertiary">=</span>
                                            <input
                                              type="text"
                                              value={ciliumLabelInputs[`${rule.id}-${epIndex}-ingress-ep`]?.value || ''}
                                              onChange={(e) => setCiliumLabelInputs({
                                                ...ciliumLabelInputs,
                                                [`${rule.id}-${epIndex}-ingress-ep`]: {
                                                  ...ciliumLabelInputs[`${rule.id}-${epIndex}-ingress-ep`],
                                                  value: e.target.value
                                                }
                                              })}
                                              onKeyDown={(e) => {
                                                if (e.key === 'Enter') {
                                                  const input = ciliumLabelInputs[`${rule.id}-${epIndex}-ingress-ep`];
                                                  if (input?.key) {
                                                    addLabelToEndpoint(rule.id, epIndex, input.key, input.value || '', 'ingress');
                                                    setCiliumLabelInputs({
                                                      ...ciliumLabelInputs,
                                                      [`${rule.id}-${epIndex}-ingress-ep`]: { key: '', value: '' }
                                                    });
                                                  }
                                                }
                                              }}
                                              className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                         focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                              placeholder="nginx"
                                            />
                                            <button
                                              onClick={() => {
                                                const input = ciliumLabelInputs[`${rule.id}-${epIndex}-ingress-ep`];
                                                if (input?.key) {
                                                  addLabelToEndpoint(rule.id, epIndex, input.key, input.value || '', 'ingress');
                                                  setCiliumLabelInputs({
                                                    ...ciliumLabelInputs,
                                                    [`${rule.id}-${epIndex}-ingress-ep`]: { key: '', value: '' }
                                                  });
                                                }
                                              }}
                                              className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                                            >
                                              <Plus className="w-3 h-3" />
                                            </button>
                                          </div>
                                        </div>
                                      ))
                                    ) : (
                                      <p className="text-xs text-tertiary italic">No endpoints defined</p>
                                    )}
                                  </div>

                                  {/* fromCIDR */}
                                  <div>
                                    <div className="flex items-center justify-between mb-2">
                                      <label className="text-xs font-medium text-secondary">From CIDR</label>
                                      <button
                                        onClick={() => addIngressCIDR(rule.id)}
                                        className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                      >
                                        <Plus className="w-3 h-3" />
                                        Add CIDR
                                      </button>
                                    </div>
                                    {rule.fromCIDR && rule.fromCIDR.length > 0 ? (
                                      rule.fromCIDR.map((cidr, cidrIndex) => (
                                        <div key={cidrIndex} className="flex items-center gap-2 mb-2">
                                          <input
                                            type="text"
                                            value={cidr}
                                            onChange={(e) => updateIngressCIDR(rule.id, cidrIndex, e.target.value)}
                                            aria-invalid={cidrFieldProps(cidr)['aria-invalid']}
                                            title={cidrFieldProps(cidr).title}
                                            className={`flex-1 bg-hubble-dark text-secondary px-2 py-1 rounded border ${cidrFieldProps(cidr).border}
                                                       focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono`}
                                            placeholder="0.0.0.0/0"
                                          />
                                          <button
                                            onClick={() => removeIngressCIDR(rule.id, cidrIndex)}
                                            className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                          >
                                            <Trash2 className="w-3 h-3" />
                                          </button>
                                        </div>
                                      ))
                                    ) : (
                                      <p className="text-xs text-tertiary italic">No CIDR rules defined</p>
                                    )}
                                  </div>

                                  {/* Ports */}
                                  <div>
                                    <div className="flex items-center justify-between mb-2">
                                      <label className="text-xs font-medium text-secondary">Ports</label>
                                      <button
                                        onClick={() => addCiliumPortToRule(rule.id, 'ingress')}
                                        className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                      >
                                        <Plus className="w-3 h-3" />
                                        Add Port
                                      </button>
                                    </div>
                                    <div className="space-y-2">
                                      {rule.toPorts && rule.toPorts.length > 0 && rule.toPorts[0].ports.length > 0 ? (
                                        rule.toPorts[0].ports.map((pp, portIndex) => (
                                          <div key={portIndex} className="bg-hubble-dark p-2 rounded border border-hubble-border">
                                            <div className="flex items-center gap-2">
                                              <select
                                                value={pp.protocol}
                                                onChange={(e) => updateCiliumPort(rule.id, portIndex, 'protocol', e.target.value, 'ingress')}
                                                className="bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                              >
                                                <option value="TCP">TCP</option>
                                                <option value="UDP">UDP</option>
                                                <option value="SCTP">SCTP</option>
                                                <option value="ANY">ANY</option>
                                              </select>
                                              <span className="text-xs text-tertiary">/</span>
                                              <input
                                                type="text"
                                                value={pp.port}
                                                onChange={(e) => updateCiliumPort(rule.id, portIndex, 'port', e.target.value, 'ingress')}
                                                aria-invalid={!isValidCiliumPort(pp.port)}
                                                title={isValidCiliumPort(pp.port) ? undefined : 'A number from 0 (any port) to 65535 or a named port'}
                                                className={`w-20 bg-hubble-card text-secondary px-2 py-1 rounded border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono ${
                                                             isValidCiliumPort(pp.port) ? 'border-hubble-border' : 'border-hubble-error'
                                                           }`}
                                                placeholder="80"
                                              />
                                              <button
                                                onClick={() => removeCiliumPortFromRule(rule.id, portIndex, 'ingress')}
                                                className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors ml-auto"
                                              >
                                                <Trash2 className="w-3 h-3" />
                                              </button>
                                            </div>
                                          </div>
                                        ))
                                      ) : (
                                        <AllPortsNote />
                                      )}
                                    </div>
                                  </div>
                                </div>
                              </div>
                            ))
                          ) : (
                            <p className="text-xs text-tertiary text-center py-4">
                              No ingress rules defined. Click &quot;Add Rule&quot; to create one.
                            </p>
                          )}
                        </div>
                      )}
                    </div>

                    {/* Cilium Egress Rules */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <div className="flex items-center justify-between mb-3">
                        <button
                          onClick={() => setIsCiliumEgressExpanded(!isCiliumEgressExpanded)}
                          className="flex items-center gap-2 text-sm font-semibold text-primary hover:text-hubble-accent transition-colors"
                        >
                          {isCiliumEgressExpanded ? (
                            <ChevronDown className="w-4 h-4 text-hubble-warning" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-hubble-warning" />
                          )}
                          Egress Rules
                          {ciliumPolicy.spec.egress && ` (${ciliumPolicy.spec.egress.length})`}
                        </button>
                        {isCiliumEgressExpanded && (
                          <button
                            onClick={addCiliumEgressRule}
                            className="px-3 py-1.5 text-xs bg-hubble-warning text-white rounded-lg hover:bg-orange-600
                                       transition-colors flex items-center gap-1"
                          >
                            <Plus className="w-3 h-3" />
                            Add Rule
                          </button>
                        )}
                      </div>
                      {isCiliumEgressExpanded && (
                        <div className="space-y-3">
                          {ciliumPolicy.spec.egress && ciliumPolicy.spec.egress.length > 0 ? (
                            ciliumPolicy.spec.egress.map((rule, index) => (
                              <div key={rule.id} className="bg-hubble-card p-3 rounded-lg border border-hubble-border">
                                <div className="flex items-center justify-between mb-2">
                                  <span className="text-xs font-medium text-secondary">Rule {index + 1}</span>
                                  <button
                                    onClick={() => removeCiliumEgressRule(rule.id)}
                                    className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                  >
                                    <Trash2 className="w-3 h-3" />
                                  </button>
                                </div>
                                <div className="space-y-3">
                                  <RuleComments comments={rule.comments} />
                                  {!ciliumRuleHasPeers(rule) && <PeerlessRuleNotice missing="peers" add="an endpoint or a CIDR" />}
                                  <EntitiesPeer label="To Entities" entities={rule.toEntities} />
                                  {/* toEndpoints */}
                                  <div>
                                    <div className="flex items-center justify-between mb-2">
                                      <label className="text-xs font-medium text-secondary">To Endpoints</label>
                                      <button
                                        onClick={() => addEgressEndpoint(rule.id)}
                                        className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                      >
                                        <Plus className="w-3 h-3" />
                                        Add Endpoint
                                      </button>
                                    </div>
                                    {rule.toEndpoints && rule.toEndpoints.length > 0 ? (
                                      rule.toEndpoints.map((ep, epIndex) => (
                                        <div key={epIndex} className="bg-hubble-dark p-3 rounded border border-hubble-border space-y-2 mb-2">
                                          <div className="flex items-center justify-between">
                                            <span className="text-xs text-tertiary">matchLabels</span>
                                            <button
                                              onClick={() => removeEgressEndpoint(rule.id, epIndex)}
                                              className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                            >
                                              <Trash2 className="w-3 h-3" />
                                            </button>
                                          </div>
                                          {Object.entries(ep.matchLabels).length > 0 && (
                                            <div className="flex flex-wrap gap-1">
                                              {Object.entries(ep.matchLabels).map(([key, value]) => (
                                                <div
                                                  key={key}
                                                  title={key === CILIUM_NAMESPACE_LABEL ? 'Peer namespace — without it Cilium scopes the selector to this policy\'s namespace' : undefined}
                                                  className={`flex items-center gap-1 px-2 py-1 rounded text-xs ${
                                                    key === CILIUM_NAMESPACE_LABEL ? 'bg-hubble-accent/20 text-hubble-accent' : 'bg-hubble-success/20 text-hubble-success'
                                                  }`}
                                                >
                                                  <span className="font-mono">{key === CILIUM_NAMESPACE_LABEL ? `namespace: ${value}` : `${key}=${value}`}</span>
                                                  <button
                                                    onClick={() => removeLabelFromEndpoint(rule.id, epIndex, key, 'egress')}
                                                    className="hover:text-hubble-error-hover transition-colors"
                                                  >
                                                    <X className="w-3 h-3" />
                                                  </button>
                                                </div>
                                              ))}
                                            </div>
                                          )}
                                          <div className="flex items-center gap-2">
                                            <input
                                              type="text"
                                              value={ciliumLabelInputs[`${rule.id}-${epIndex}-egress-ep`]?.key || ''}
                                              onChange={(e) => setCiliumLabelInputs({
                                                ...ciliumLabelInputs,
                                                [`${rule.id}-${epIndex}-egress-ep`]: {
                                                  ...ciliumLabelInputs[`${rule.id}-${epIndex}-egress-ep`],
                                                  key: e.target.value
                                                }
                                              })}
                                              className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                         focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                              placeholder="app"
                                            />
                                            <span className="text-xs text-tertiary">=</span>
                                            <input
                                              type="text"
                                              value={ciliumLabelInputs[`${rule.id}-${epIndex}-egress-ep`]?.value || ''}
                                              onChange={(e) => setCiliumLabelInputs({
                                                ...ciliumLabelInputs,
                                                [`${rule.id}-${epIndex}-egress-ep`]: {
                                                  ...ciliumLabelInputs[`${rule.id}-${epIndex}-egress-ep`],
                                                  value: e.target.value
                                                }
                                              })}
                                              onKeyDown={(e) => {
                                                if (e.key === 'Enter') {
                                                  const input = ciliumLabelInputs[`${rule.id}-${epIndex}-egress-ep`];
                                                  if (input?.key) {
                                                    addLabelToEndpoint(rule.id, epIndex, input.key, input.value || '', 'egress');
                                                    setCiliumLabelInputs({
                                                      ...ciliumLabelInputs,
                                                      [`${rule.id}-${epIndex}-egress-ep`]: { key: '', value: '' }
                                                    });
                                                  }
                                                }
                                              }}
                                              className="flex-1 bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                         focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                              placeholder="nginx"
                                            />
                                            <button
                                              onClick={() => {
                                                const input = ciliumLabelInputs[`${rule.id}-${epIndex}-egress-ep`];
                                                if (input?.key) {
                                                  addLabelToEndpoint(rule.id, epIndex, input.key, input.value || '', 'egress');
                                                  setCiliumLabelInputs({
                                                    ...ciliumLabelInputs,
                                                    [`${rule.id}-${epIndex}-egress-ep`]: { key: '', value: '' }
                                                  });
                                                }
                                              }}
                                              className="px-2 py-1 bg-hubble-success text-white rounded text-xs hover:bg-hubble-success-hover transition-colors"
                                            >
                                              <Plus className="w-3 h-3" />
                                            </button>
                                          </div>
                                        </div>
                                      ))
                                    ) : (
                                      <p className="text-xs text-tertiary italic">No endpoints defined</p>
                                    )}
                                  </div>

                                  {/* toCIDR */}
                                  <div>
                                    <div className="flex items-center justify-between mb-2">
                                      <label className="text-xs font-medium text-secondary">To CIDR</label>
                                      <button
                                        onClick={() => addEgressCIDR(rule.id)}
                                        className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                      >
                                        <Plus className="w-3 h-3" />
                                        Add CIDR
                                      </button>
                                    </div>
                                    {rule.toCIDR && rule.toCIDR.length > 0 ? (
                                      rule.toCIDR.map((cidr, cidrIndex) => (
                                        <div key={cidrIndex} className="flex items-center gap-2 mb-2">
                                          <input
                                            type="text"
                                            value={cidr}
                                            onChange={(e) => updateEgressCIDR(rule.id, cidrIndex, e.target.value)}
                                            aria-invalid={cidrFieldProps(cidr)['aria-invalid']}
                                            title={cidrFieldProps(cidr).title}
                                            className={`flex-1 bg-hubble-dark text-secondary px-2 py-1 rounded border ${cidrFieldProps(cidr).border}
                                                       focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono`}
                                            placeholder="0.0.0.0/0"
                                          />
                                          <button
                                            onClick={() => removeEgressCIDR(rule.id, cidrIndex)}
                                            className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                          >
                                            <Trash2 className="w-3 h-3" />
                                          </button>
                                        </div>
                                      ))
                                    ) : (
                                      <p className="text-xs text-tertiary italic">No CIDR rules defined</p>
                                    )}
                                  </div>

                                  {/* Ports */}
                                  <div>
                                    <div className="flex items-center justify-between mb-2">
                                      <label className="text-xs font-medium text-secondary">Ports</label>
                                      <button
                                        onClick={() => addCiliumPortToRule(rule.id, 'egress')}
                                        className="text-xs text-hubble-accent hover:text-hubble-accent-hover flex items-center gap-1"
                                      >
                                        <Plus className="w-3 h-3" />
                                        Add Port
                                      </button>
                                    </div>
                                    <div className="space-y-2">
                                      {rule.toPorts && rule.toPorts.length > 0 && rule.toPorts[0].ports.length > 0 ? (
                                        rule.toPorts[0].ports.map((pp, portIndex) => (
                                          <div key={portIndex} className="bg-hubble-dark p-2 rounded border border-hubble-border">
                                            <div className="flex items-center gap-2">
                                              <select
                                                value={pp.protocol}
                                                onChange={(e) => updateCiliumPort(rule.id, portIndex, 'protocol', e.target.value, 'egress')}
                                                className="bg-hubble-card text-secondary px-2 py-1 rounded border border-hubble-border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                              >
                                                <option value="TCP">TCP</option>
                                                <option value="UDP">UDP</option>
                                                <option value="SCTP">SCTP</option>
                                                <option value="ANY">ANY</option>
                                              </select>
                                              <span className="text-xs text-tertiary">/</span>
                                              <input
                                                type="text"
                                                value={pp.port}
                                                onChange={(e) => updateCiliumPort(rule.id, portIndex, 'port', e.target.value, 'egress')}
                                                aria-invalid={!isValidCiliumPort(pp.port)}
                                                title={isValidCiliumPort(pp.port) ? undefined : 'A number from 0 (any port) to 65535 or a named port'}
                                                className={`w-20 bg-hubble-card text-secondary px-2 py-1 rounded border
                                                           focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs font-mono ${
                                                             isValidCiliumPort(pp.port) ? 'border-hubble-border' : 'border-hubble-error'
                                                           }`}
                                                placeholder="80"
                                              />
                                              <button
                                                onClick={() => removeCiliumPortFromRule(rule.id, portIndex, 'egress')}
                                                className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors ml-auto"
                                              >
                                                <Trash2 className="w-3 h-3" />
                                              </button>
                                            </div>
                                          </div>
                                        ))
                                      ) : (
                                        <AllPortsNote />
                                      )}
                                    </div>
                                  </div>
                                </div>
                              </div>
                            ))
                          ) : (
                            <p className="text-xs text-tertiary text-center py-4">
                              No egress rules defined. Click &quot;Add Rule&quot; to create one.
                            </p>
                          )}
                        </div>
                      )}
                    </div>
                  </>
                ) : policyType === 'seccomp' && seccompProfile ? (
                  /* Seccomp Profile Visual Editor */
                  <>
                    {crIssues.length > 0 && <CrBlockedNotice issues={crIssues} />}

                    {/* Default Action */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <h3 className="text-sm font-semibold text-primary mb-3">Default Action</h3>
                      <div className="space-y-2">
                        <div className="flex items-center gap-3">
                          <label className="text-xs text-tertiary">Action for syscalls not explicitly allowed:</label>
                          <select
                            value={seccompProfile.defaultAction}
                            onChange={(e) => updateSeccompDefaultAction(e.target.value as SeccompAction)}
                            className="bg-hubble-card text-primary px-3 py-2 rounded border border-hubble-border
                                       focus:outline-none focus:ring-2 focus:ring-hubble-accent focus:border-transparent text-sm"
                          >
                            {(seccompFormat === 'kguardian' ? withCurrent(CR_DEFAULT_ACTIONS, seccompProfile.defaultAction) : SECCOMP_ACTIONS).map(action => (
                              <option key={action} value={action}>
                                {action}{seccompFormat === 'kguardian' && !(CR_DEFAULT_ACTIONS as readonly string[]).includes(action) ? NOT_IN_CR : ''}
                              </option>
                            ))}
                          </select>
                        </div>
                        <div className="flex items-start gap-2 mt-2 p-2 bg-hubble-card/50 rounded border border-hubble-border/50">
                          <span className="text-hubble-accent text-xs">ℹ️</span>
                          <p className="text-xs text-tertiary">
                            <span className="text-secondary font-medium">{seccompProfile.defaultAction}:</span>{' '}
                            {SECCOMP_ACTION_DESCRIPTIONS[seccompProfile.defaultAction]}
                          </p>
                        </div>
                      </div>
                    </div>

                    {/* Non-fatal generation warning (e.g. unrecognized arch → no
                        architectures selected). The profile still renders so the
                        user can fix it below. */}
                    {generationWarning && (
                      <div className="bg-hubble-warning/10 border border-hubble-warning/40 text-hubble-warning text-xs rounded-lg p-3">
                        ⚠️ {generationWarning}
                      </div>
                    )}

                    {/* Architectures */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <h3 className="text-sm font-semibold text-primary mb-3">Architectures</h3>
                      <div className="flex flex-wrap gap-2">
                        {(seccompFormat === 'kguardian'
                          ? [...CR_ARCHITECTURES, ...(seccompProfile.architectures ?? []).filter((a) => !(CR_ARCHITECTURES as readonly string[]).includes(a))]
                          : ARCHITECTURES
                        ).map(arch => (
                          <button
                            key={arch}
                            onClick={() => toggleArchitecture(arch)}
                            className={`px-3 py-1.5 text-xs rounded-lg border transition-all ${
                              seccompProfile.architectures?.includes(arch)
                                ? 'bg-hubble-accent/20 border-hubble-accent text-hubble-accent'
                                : 'border-hubble-border text-secondary hover:border-hubble-accent/50'
                            }`}
                          >
                            {arch.replace('SCMP_ARCH_', '')}
                          </button>
                        ))}
                      </div>
                    </div>

                    {/* Syscall Rules */}
                    <div className="bg-hubble-dark p-4 rounded-lg border border-hubble-border">
                      <div className="flex items-center justify-between mb-3">
                        <button
                          onClick={() => setIsSyscallsExpanded(!isSyscallsExpanded)}
                          className="flex items-center gap-2 text-sm font-semibold text-primary hover:text-hubble-accent transition-colors"
                        >
                          {isSyscallsExpanded ? (
                            <ChevronDown className="w-4 h-4 text-hubble-success" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-hubble-success" />
                          )}
                          Syscall Rules
                          {seccompProfile.syscalls && ` (${seccompProfile.syscalls.length})`}
                        </button>
                        {isSyscallsExpanded && (
                          <button
                            onClick={addSyscallRule}
                            className="px-3 py-1.5 text-xs bg-hubble-success text-white rounded-lg hover:bg-hubble-success-hover
                                       transition-colors flex items-center gap-1"
                          >
                            <Plus className="w-3 h-3" />
                            Add Rule
                          </button>
                        )}
                      </div>
                      {isSyscallsExpanded && (
                        <div className="space-y-3">
                          {seccompProfile.syscalls && seccompProfile.syscalls.length > 0 ? (
                            seccompProfile.syscalls.map((rule, index) => (
                              <div key={index} className="bg-hubble-card p-3 rounded-lg border border-hubble-border">
                                <div className="flex items-center justify-between mb-3">
                                  <div className="flex items-center gap-3">
                                    <span className="text-xs font-medium text-secondary">Rule {index + 1}</span>
                                    <select
                                      value={rule.action}
                                      onChange={(e) => updateSyscallAction(index, e.target.value as SeccompAction)}
                                      className="bg-hubble-dark text-secondary px-2 py-1 rounded border border-hubble-border
                                                 focus:outline-none focus:ring-1 focus:ring-hubble-accent text-xs"
                                    >
                                      {(seccompFormat === 'kguardian' ? withCurrent(CR_RULE_ACTIONS, rule.action) : SECCOMP_ACTIONS).map(action => (
                                        <option key={action} value={action}>
                                          {action}{seccompFormat === 'kguardian' && !(CR_RULE_ACTIONS as readonly string[]).includes(action) ? NOT_IN_CR : ''}
                                        </option>
                                      ))}
                                    </select>
                                  </div>
                                  <button
                                    onClick={() => removeSyscallRule(index)}
                                    className="p-1 text-hubble-error hover:bg-hubble-error/20 rounded transition-colors"
                                    title="Remove rule"
                                  >
                                    <Trash2 className="w-3 h-3" />
                                  </button>
                                </div>
                                <div className="flex items-start gap-2 mb-3 p-2 bg-hubble-dark/50 rounded border border-hubble-border/30">
                                  <span className="text-hubble-accent text-xs">ℹ️</span>
                                  <p className="text-xs text-tertiary">
                                    {SECCOMP_ACTION_DESCRIPTIONS[rule.action]}
                                  </p>
                                </div>
                                <div>
                                  <label className="text-xs font-medium text-secondary mb-2 block">Syscalls ({rule.names.length})</label>
                                  <div className="flex flex-wrap gap-2 mb-2">
                                    {rule.names.map((syscall, syscallIndex) => (
                                      <div
                                        key={syscallIndex}
                                        className="flex items-center gap-1 bg-hubble-dark px-2 py-1 rounded border border-hubble-border"
                                      >
                                        <span className="text-xs text-secondary font-mono">{syscall}</span>
                                        <button
                                          onClick={() => removeSyscallFromRule(index, syscallIndex)}
                                          className="text-hubble-error hover:text-hubble-error-hover transition-colors"
                                          title="Remove syscall"
                                        >
                                          <X className="w-3 h-3" />
                                        </button>
                                      </div>
                                    ))}
                                  </div>
                                  <div className="relative">
                                    <div className="flex items-center gap-1">
                                      <input
                                        type="text"
                                        placeholder="Type syscall name..."
                                        value={syscallInputValues[index] || ''}
                                        onChange={(e) => {
                                          handleSyscallInputChange(index, e.target.value);
                                          clearSyscallError(index);
                                        }}
                                        onKeyDown={(e) => handleSyscallKeyDown(index, e, (syscall) => {
                                          const success = addSyscallToRule(index, syscall);
                                          if (success) {
                                            clearSyscallInput(index);
                                          }
                                        })}
                                        className={`w-48 bg-hubble-dark text-secondary px-2 py-1 rounded border text-xs font-mono
                                                   focus:outline-none focus:ring-1 focus:ring-hubble-accent ${
                                                     syscallErrors[index]
                                                       ? 'border-hubble-error'
                                                       : 'border-hubble-border'
                                                   }`}
                                      />
                                      <span className="text-xs text-tertiary">↑↓ to navigate, Enter to add</span>
                                    </div>

                                    {/* Autocomplete dropdown */}
                                    {syscallSuggestions[index] && syscallSuggestions[index].length > 0 && (
                                      <div className="absolute z-10 mt-1 w-48 bg-hubble-dark border border-hubble-border rounded-lg shadow-lg max-h-48 overflow-y-auto">
                                        {syscallSuggestions[index].map((suggestion, suggestionIndex) => (
                                          <button
                                            key={suggestionIndex}
                                            type="button"
                                            onClick={() => {
                                              const success = addSyscallToRule(index, suggestion);
                                              if (success) {
                                                clearSyscallInput(index);
                                              }
                                            }}
                                            className={`w-full text-left px-3 py-1.5 text-xs font-mono hover:bg-hubble-card transition-colors ${
                                              (activeSuggestionIndex[index] ?? -1) === suggestionIndex
                                                ? 'bg-hubble-accent text-white'
                                                : 'text-secondary'
                                            }`}
                                          >
                                            {suggestion}
                                          </button>
                                        ))}
                                      </div>
                                    )}

                                    {/* Validation error */}
                                    {syscallErrors[index] && (
                                      <div className="flex items-center gap-1 mt-1 text-hubble-error">
                                        <AlertCircle className="w-3 h-3" />
                                        <span className="text-xs">{syscallErrors[index]}</span>
                                      </div>
                                    )}
                                  </div>
                                </div>
                              </div>
                            ))
                          ) : (
                            <p className="text-xs text-tertiary text-center py-4">
                              No syscall rules defined. Click "Add Rule" to create one.
                            </p>
                          )}
                        </div>
                      )}
                    </div>
                  </>
                ) : null}
              </div>
            )}
          </div>

          {/* Footer */}
          <div className="border-t border-hubble-border px-6 py-4">
            <div className="flex items-center justify-between">
              <p className="text-xs text-tertiary">
                {policyType === 'seccomp'
                  ? syscallsNotice
                    ? noSyscalls
                      ? 'The syscall read for this workload failed and the profile allows no syscalls: enforcing it denies every syscall.'
                      : "This profile was generated from incomplete syscalls: a member pod's syscall read failed, so syscalls may be missing."
                    : seccompFormat === 'spo'
                    ? 'Generated from observed syscalls, exported as a Security Profiles Operator SeccompProfile CR (requires SPO).'
                    : seccompFormat === 'json'
                      ? 'Generated from observed syscalls, exported as a raw seccomp JSON document.'
                      : 'Generated from observed syscalls, exported as a kguardian.dev SeccompProfile CR. Commit it, apply it, and reference the node path in your pod template — kguardian never applies it for you.'
                  : denyAll
                    ? `${
                      denyAllCause === 'read-failed'
                        ? 'The traffic read for this workload failed and the policy has no rules'
                        : denyAllCause === 'no-traffic'
                          ? 'No traffic was observed for this workload and the policy has no rules'
                          : `This policy has no rules but still covers ${describeDenied(deniedDirections).replace(/^all /, '')}`
                    }: applying it denies ${describeDenied(deniedDirections)}.`
                    : incompleteNotice
                      ? "This policy was generated from incomplete network traffic: a member pod's read failed, so peers may be missing."
                      : networkFormat === 'audit'
                        ? 'Generated from observed traffic, exported as a kguardian.dev AuditNetworkPolicy: same spec, nothing is dropped; the evaluator reports what it would deny. Promote with kubectl kguardian audit promote when it is quiet.'
                        : 'This policy was generated from observed network traffic. Review and customize before applying.'}
              </p>
              <div className="flex gap-2">
                <button
                  onClick={onClose}
                  className="px-4 py-2 text-sm text-secondary hover:text-primary hover:bg-hubble-dark rounded-lg transition-colors"
                >
                  Close
                </button>
                <button
                  onClick={handleDownload}
                  className="px-4 py-2 text-sm bg-hubble-accent text-white rounded-lg hover:bg-hubble-accent-hover transition-colors whitespace-nowrap"
                >
                  {/* One label for every format. The footer note above already
                      says which resource is about to be written, and a button
                      that renames itself per format read as a different action
                      each time rather than the one thing it does. Deny-all is
                      not a format but a consequence, so it keeps its warning. */}
                  {policyType !== 'seccomp' && denyAll
                    ? `Save Deny-All ${deniedDirections.length === 1 ? `${deniedDirections[0]} ` : ''}Policy`
                    : 'Save Policy'}
                </button>
              </div>
            </div>
          </div>
    </Modal>
  );
};

export default NetworkPolicyEditor;
