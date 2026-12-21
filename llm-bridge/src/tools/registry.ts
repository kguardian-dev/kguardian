// Single source of truth for the assistant's tool set. Ported from the
// former mcp-server's tools/all_tools.go toolDefs — names and descriptions must
// stay identical (the G1 parity test pins them against the former Go server's
// goldens). The provider loops build their provider-specific tool schema from
// `parameters`; the system-prompt tool guide is generated from this list, so
// there is now exactly one place a tool is described.

export interface ToolDef {
  name: string;
  description: string;
  // JSON Schema for the tool input, as the LLM providers consume it.
  parameters: {
    type: "object";
    properties: Record<string, { type: string; description: string }>;
    required: string[];
  };
}

const str = (description: string) => ({ type: "string", description });

// Vulnerability list filters, shared by get_image_vulnerabilities and
// list_vulnerabilities; the broker applies them.
const KEV_PARAM = { type: "boolean", description: "Optional: true = only those a source lists in CISA KEV; false = only those a source says are not. Unknown (null) rows are excluded either way." };
const EPSS_PARAM = { type: "number", description: "Optional: only those with EPSS at or above this probability (0-1, e.g. 0.1). Unknown EPSS is excluded." };
const IN_USE_PARAM = str("Optional comma-separated in-use states: executed, loaded, unknown, installed_not_observed");
const TIER_PARAM = str("Optional comma-separated risk tiers: P0, P1, P2, Background");

export const TOOL_DEFS: ToolDef[] = [
  {
    name: "get_pod_network_traffic",
    description:
      "Get network traffic for a specific pod by name. Returns source/destination IPs, ports, protocols, ingress/egress types, and packet decisions. Use when the user asks about a specific pod's connections or traffic. Requires only pod_name (not namespace-scoped — the broker resolves by name cluster-wide).",
    parameters: { type: "object", properties: { pod_name: str("The name of the pod to query traffic for") }, required: ["pod_name"] },
  },
  {
    name: "get_pod_syscalls",
    description:
      "Get system calls made by a specific pod. Returns syscall names, frequencies, and architecture. Use when the user asks about a pod's syscalls, seccomp profile, or suspicious behavior. Requires only pod_name (not namespace-scoped).",
    parameters: { type: "object", properties: { pod_name: str("The name of the pod to query syscalls for") }, required: ["pod_name"] },
  },
  {
    name: "get_pod_details",
    description:
      "Look up a pod by its IP address. Returns pod name, namespace, IP, and full Kubernetes pod object. Use when the user has an IP address and wants to identify which pod it belongs to. Requires only ip.",
    parameters: { type: "object", properties: { ip: str("The IP address of the pod to query") }, required: ["ip"] },
  },
  {
    name: "get_service_details",
    description:
      "Look up a Kubernetes service by its cluster IP. Returns service name, namespace, IP, ports, and full service spec. Use when the user has a service IP and wants to identify the service. Requires only ip.",
    parameters: { type: "object", properties: { ip: str("The IP address of the service to query") }, required: ["ip"] },
  },
  {
    name: "get_cluster_traffic",
    description:
      "Get a summary of network traffic across the cluster. Returns per-pod counts (ingress/egress, allow/drop, unique peers) plus a cluster-wide total_drop_count — not raw records. Dropped flows (decision=DROP) come from the eBPF network-policy-drop probe, so this also answers 'what traffic is being blocked/dropped'. Accepts an optional namespace filter. Use for overall traffic patterns, 'what pods are communicating', or 'where is traffic being dropped'.",
    parameters: { type: "object", properties: { namespace: str("Optional Kubernetes namespace to filter results. If omitted, returns a summary of all namespaces.") }, required: [] },
  },
  {
    name: "get_cluster_pods",
    description:
      "List pods in the cluster with compact metadata (name, namespace, IP, node, status). Heavyweight fields like pod_obj are stripped. Accepts an optional namespace parameter to filter results. Use when the user asks 'what pods are running' or needs a pod inventory.",
    parameters: { type: "object", properties: { namespace: str("Optional Kubernetes namespace to filter results. If omitted, returns pods from all namespaces.") }, required: [] },
  },
  {
    name: "get_pod_details_by_name",
    description:
      "Look up a pod by its name. Returns identity (name, namespace, IP, node, workload selector labels) with the heavyweight pod_obj stripped. Use when the user names a pod (e.g. from a traffic record) and wants its details — prefer this over get_pod_details, which requires an IP.",
    parameters: { type: "object", properties: { pod_name: str("The name of the pod to look up") }, required: ["pod_name"] },
  },
  {
    name: "list_services",
    description:
      "List Kubernetes services in the cluster with compact metadata (name, namespace, cluster IP, selector, ports). Accepts an optional namespace parameter to filter results. Use when the user asks 'what services exist' or needs a service inventory — get_service_details only resolves a single known IP.",
    parameters: { type: "object", properties: { namespace: str("Optional Kubernetes namespace to filter results. If omitted, returns services across all namespaces.") }, required: [] },
  },
  {
    name: "get_pods_on_node",
    description:
      "List the pods recorded on a specific Kubernetes node (compact metadata: name, namespace, IP, node, workload labels; live pods only). Use for blast-radius / 'what runs on node X' / 'which workloads share a node' questions. Requires node.",
    parameters: { type: "object", properties: { node: str("The name of the Kubernetes node to list pods for") }, required: ["node"] },
  },
  {
    name: "get_audit_verdicts",
    description:
      "Get network-policy evaluation verdicts — flows the AuditNetworkPolicy/AuditClusterNetworkPolicy engine evaluated as Allow or WouldDeny. Returns source/destination pod+namespace, port, protocol, direction, the human-readable reason, and observed_at, newest first. All filters optional: policy, namespace (a single namespace; omit to span all, which includes cluster-scoped), cluster_scoped (true = ONLY cluster-scoped verdicts), verdict ('Allow'|'WouldDeny'), direction ('Ingress'|'Egress'), limit (default 100, max 500). Use for security questions like 'what traffic would be denied', 'why is this flow blocked', or 'show recent policy violations'.",
    parameters: {
      type: "object",
      properties: {
        policy: str("Optional policy name to filter by (matches an AuditNetworkPolicy or AuditClusterNetworkPolicy by name)."),
        namespace: str("Optional policy namespace to filter to a single namespace's verdicts. Omit to span all namespaces."),
        cluster_scoped: { type: "boolean", description: "Set true to return ONLY cluster-scoped verdicts. Takes precedence over namespace." },
        verdict: str("Optional verdict filter: 'Allow' or 'WouldDeny'."),
        direction: str("Optional direction filter: 'Ingress' or 'Egress'."),
        limit: { type: "integer", description: "Max verdicts to return (default 100, max 500)." },
      },
      required: [],
    },
  },
  {
    name: "generate_network_policy",
    description:
      "Generate a least-privilege Kubernetes NetworkPolicy (or CiliumNetworkPolicy) for a pod from its observed traffic. Returns YAML for the user to review before applying, not a policy that is safe to apply unread. Its '#' comment lines are part of the result. The block at the top says what the policy selects: either a note that it selects by the stored selector of the pod's workload, so it applies to every pod carrying those labels while its rules come from this one pod's traffic, or a '# WARNING:' block (the pod is selected by all of its own labels and the policy stops matching when one of them changes; the selector is empty and selects the whole namespace; the pod is host-network and cannot be selected; the cluster's CNI does not read or enforce this kind of policy). Some rules carry a comment above them, most carry none: '# WARNING: peer ...' when a peer pod is selected by its own labels and those include a per-revision or per-pod key, so the rule stops matching at the peer's next rollout or run and that traffic is then denied; a plain note for a peer selected by its own labels otherwise, for a host-network peer, for an unattributed peer and for a Service port that could not be mapped. A peer selected by a Service's selector or by its workload's stored selector has no comment. Relay the top block and every '# WARNING:' line to the user. Parameters: pod_name (required); policy_type ('kubernetes' for a standard NetworkPolicy — the default — or 'cilium'). Use when the user asks to 'generate/create a network policy', 'lock down this pod', or 'restrict traffic for X'. The rules are deterministically synthesised from captured flows, not guessed.",
    parameters: { type: "object", properties: { pod_name: str("The name of the pod to generate a least-privilege network policy for"), policy_type: str("Policy flavour: 'kubernetes' (standard NetworkPolicy, default) or 'cilium' (CiliumNetworkPolicy)") }, required: ["pod_name"] },
  },
  {
    name: "generate_seccomp_profile",
    description:
      "Generate a seccomp profile for a pod from its observed syscalls. Returns JSON: { pod_name, namespace, capture: { level, complete }, mode, note?, profile }. profile is the seccomp JSON and allow-lists the observed syscalls. Only a 'full' syscall capture records every syscall, so mode is 'enforce' (profile.defaultAction SCMP_ACT_ERRNO, which denies the rest) only when capture.complete is true. Otherwise mode is 'audit': profile.defaultAction is SCMP_ACT_LOG, which logs the rest and blocks nothing, and note says why and how to raise the capture tier. capture.level 'unknown' means kguardian has no tier on record for the pod and is never treated as full. Parameter: pod_name (required). Use when the user asks to 'generate/create a seccomp profile' or 'restrict syscalls for X'.",
    parameters: { type: "object", properties: { pod_name: str("The name of the pod to generate a seccomp profile for") }, required: ["pod_name"] },
  },
  // --- compute gauges & noisy-neighbour detection (design: compute-contention-monitoring.md) ---
  {
    name: "get_pod_compute",
    description:
      "Get live compute state for a pod: per-container CPU usage (millicores) vs request/limit, CFS throttling, cgroup PSI pressure, memory working set vs limit, OOM/refault counters, scheduler run-queue latency (p50/p95/p99) and the heaviest cgroups that pre-empted it (blame, at most 5 per container; blame_omitted and blame_omitted_wait_ns count the rest of the controller's per-sample top 20, so a culprit's share is its wait_ns over the listed waits plus blame_omitted_wait_ns, a share of the top 20 rather than of every culprit) — plus a 60-minute history summary (avg/max/p99 CPU, throttled ratio, peak pressure) per container. THE tool for 'why is pod X slow', 'is X CPU-starved or throttled', 'is X under memory pressure'. Requires namespace AND pod_name. Follow up with get_compute_findings to see if the broker has raised a finding (noisy-neighbor, cpu-throttled, ...) for it.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Kubernetes namespace of the pod (required — compute data is namespace-scoped)"),
        pod_name: str("The name of the pod to inspect"),
      },
      required: ["namespace", "pod_name"],
    },
  },
  {
    name: "get_compute_findings",
    description:
      "Get the broker's compute findings: noisy-neighbor (victim starved by a named culprit pod/system unit, with blame share), cpu-contended (starved, no dominant culprit), cpu-throttled (victim hitting its own CPU limit — raise the limit, no culprit), memory-pressure (node memory pressure with a culprit), memory-limit-thrash (victim thrashing under its own memory limit). Each finding carries victim, culprit (or null), evidence and a human-readable message. culprit.blame_share is the culprit's share of the victim's CPU wait for noisy-neighbor, or of the node's memory overage for memory-pressure. Filters optional: namespace (victim's namespace), node; omit both for the whole cluster. The response also carries truncated (true when the broker stopped after its victim budget — narrow by namespace/node), victims_evaluated, and history_disabled (true when compute history retention is off, so an empty findings list means 'not evaluated', not 'all clear'). THE tool for 'who is the noisy neighbour', 'what is starving X', 'which pods are throttled', 'any compute problems in namespace Y'.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Optional namespace filter (matches the victim's namespace; culprits may live in another namespace)"),
        node: str("Optional node name filter"),
      },
      required: [],
    },
  },
  {
    name: "get_node_contention",
    description:
      "Get raw scheduler contention pairs on a node: which cgroup (culprit pod container, system unit or kernel) pre-empted which victim container, with pre-emption count and total wait time over the window (default 5 minutes). Lower-level than get_compute_findings — use it to rank every bully on a node, check a suspected culprit that has not crossed the finding threshold, or explain the blame behind a noisy-neighbor finding. Requires node; minutes optional.",
    parameters: {
      type: "object",
      properties: {
        node: str("The Kubernetes node to inspect"),
        minutes: { type: "integer", description: "Look-back window in minutes (default 5, max 10080)." },
      },
      required: ["node"],
    },
  },
  // --- workload security profile & image inventory (#1533) -------------------
  // Every description carries the two rules the model must not break:
  // null/unknown is never "safe", and kguardian recommends but never applies.
  {
    name: "get_workload_security_profile",
    description:
      "Get a workload's security profile, computed live by the broker: posture (status ok|warn|risk|unknown derived from findings — there is no numeric score — plus coverage 0-1 = the share of the four core dimensions kguardian has data for, unknownDimensions, and one reason per dimension that is not ok), the top findings (attention) and all findings with severity, controls (NetworkPolicy audit, SeccompProfile CR), readiness checks, observed exposure, and per-dimension detail — podSecurity (Pod Security Standards level with levelConfidence, per-container securityContext and failing checks, and a recommended securityContext patch), network (observed peers, audit verdicts), syscalls (observed set, capture completeness, SeccompProfile CR sync, denials), images (running digests per container, and supplyChain: the worst signature verdict over the current digests with signer, reason and checkedAt, plus each digest's result), compute (requests/limits). drift: items (tagMoved, imageChangedSinceExport, securityContextRegression, unshippedExecutable = files a container ran that its image did not ship), evaluated, and notEvaluated with reasons; a check not evaluated is never 'no drift', and drift never sets posture. null anywhere means UNKNOWN (no data or not configured) — never treat it as safe, passing, zero or none; readiness ok:null means kguardian can't tell. posture.status is 'ok' only when all four core dimensions are known and ok; with any unknown dimension it is the worst known status if that is warn or risk, else 'unknown', so always quote coverage and unknownDimensions with it. images is 'unknown' until vulnerability data exists (its digests and crash-loop/pull findings are inventory facts, not a verdict), except 'risk' when a running image's signature does not verify. In images.supplyChain 'verified' means a valid signature, not a trusted signer; unknown or not_checked is UNKNOWN, never signed or unsigned. Check a digest's signers with get_image_signers and whether a policy accepts them with explain_image_trust. A podSecurity level of 'restricted' is only an upper bound (checks kguardian cannot see, such as hostPath, hostPort and AppArmor, may still lower it), so podSecurity is 'unknown' rather than 'ok' there; never call a workload PSS-restricted-compliant. kguardian only recommends: the patch and any generated policy are for the user to review and apply; nothing is applied. Requires namespace, kind (case-sensitive: Deployment, StatefulSet, DaemonSet, CronJob, Job, Pod, ...) and name (the workload name, not a pod name). found=false means kguardian has no data for the workload. Use for 'how secure is X', 'what should I fix on X', 'what PSS level does X meet', 'give me a securityContext for X'.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Namespace of the workload"),
        kind: str("Workload kind, case-sensitive: Deployment, StatefulSet, DaemonSet, CronJob, Job, ReplicaSet or Pod (for a pod with no owner)"),
        name: str("Workload name (e.g. the Deployment name, not a pod name)"),
      },
      required: ["namespace", "kind", "name"],
    },
  },
  {
    name: "list_workload_profiles",
    description:
      "List workloads with their security posture summary from the broker's profile read model: namespace, kind, name, revision, posture (status ok|warn|risk|unknown from findings — there is no numeric score — coverage, unknownDimensions), per-dimension status (podSecurity also its level and levelConfidence) and finding counts by severity. Status 'unknown' or any null means kguardian has no data to judge, never safe or fine; posture.status is 'ok' only when all four core dimensions are known and ok; with any unknown dimension it is the worst known status if that is warn or risk, else 'unknown' (so today almost nothing is 'ok'); always mention coverage. Rows are refreshed every few minutes (computedAt). kguardian reports and recommends; it applies nothing. Filters optional: namespace, posture ('ok'|'warn'|'risk'|'unknown'), limit (default 25, max 100). truncated=true means more workloads match; narrow the filter. Use for 'which workloads are riskiest', 'posture of namespace X', 'what has no data yet'. Follow up with get_workload_security_profile for detail.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Optional namespace filter"),
        posture: str("Optional posture status filter: 'ok', 'warn', 'risk' or 'unknown'"),
        limit: { type: "integer", description: "Max workloads to return (default 25, max 100)." },
      },
      required: [],
    },
  },
  {
    name: "diff_workload_profile",
    description:
      "Compare two stored versions (revisions) of a workload's security profile: per dimension (podSecurity, images, syscalls, network) what changed — PSS level and securityContext fields, digests added/removed per container, syscalls added/removed, SeccompProfile CR changes, network rules added/removed. A version is recorded whenever the observed policy-relevant behaviour changes; it is not a record of what was applied. Defaults: to = latest revision, from = the one before it. A null scalar in the diff means unchanged; within a {from,to} pair null means unset or unknown at that revision, never 'safe'. kguardian recommends but never applies. Requires namespace, kind, name; from and to are optional revision numbers (from < to). Use for 'what changed in X since last week', 'why did X's posture drop', 'did the new release add syscalls or egress'.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Namespace of the workload"),
        kind: str("Workload kind, case-sensitive (Deployment, StatefulSet, DaemonSet, CronJob, Job, Pod, ...)"),
        name: str("Workload name"),
        from: { type: "integer", description: "Optional older revision (default: the revision before `to`)." },
        to: { type: "integer", description: "Optional newer revision (default: the latest)." },
      },
      required: ["namespace", "kind", "name"],
    },
  },
  {
    name: "get_image_inventory",
    description:
      "List the image digests workloads run, from the broker's image inventory: digest, repository, tags, digestKind, firstSeen/lastSeen and runningContainers (containers running it now; 0 = no longer running, which says nothing about safety), and on brokers with the node catalog sbomSources (which sources hold an SBOM) and nodeCatalog (the node catalog's state, reason, platform, completeness). A null or missing field is unknown, never safe. Inventory only — it has NO vulnerability or signature data and no SBOM contents, so never describe an image as vulnerable, clean, signed or unsigned from this tool; an image the node catalog could not assess is unknown, not clean. Filters optional: namespace (images some workload in that namespace runs), repository (exact normalised name, e.g. docker.io/library/nginx), limit (default 25, max 100). truncated=true means more images exist than were returned; narrow by namespace or repository. Use for 'what images run in X', 'which digest of nginx is deployed', 'is image Y still running'. kguardian only reports: it never applies or changes anything.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Optional namespace: only images some workload in it runs."),
        repository: str("Optional exact normalised repository, e.g. docker.io/library/nginx."),
        limit: { type: "integer", description: "Max images to return (default 25, max 100)." },
      },
      required: [],
    },
  },
  // --- vulnerabilities, CVE exposure and SBOMs (#1533 P1-7) ----------------
  // Every description forbids inventing vulnerability ids and says that
  // missing data and inUse are unknown, never safe.
  {
    name: "get_image_vulnerabilities",
    description:
      "Get the vulnerability findings for one image digest, deduplicated across sources (trivy-operator, grype, registry), most severe first: id, package, installedVersion, fixedVersions (every source's fix, in source order, not version order: quote all), fixable, severity, score, kev/epss (null = unknown, not 'not exploited'), sources, plus the per-source reports (scanner, scannedAt, join to the running image, sbomTrust). reports empty / noVulnerabilityData=true means no source has scanned the image: UNKNOWN, never clean or safe. Each finding has inUseState (executed, loaded, unknown, installed_not_observed, from observed exec and shared-library capture; unknown is potentially reachable, never unused) with inUseDetail (reason, coverage, observedSince), and a risk tier (P0, P1, P2, Background) with tierFactors explaining it; the result note defines both. Findings come from Trivy Operator reports and, when the opt-in supplychain matcher is enabled, from kguardian's own Grype matcher, which matches SBOMs; kguardian never blocks or applies anything. NEVER invent vulnerability ids: every CVE/GHSA id in your answer must appear in this tool's output. Requires digest (sha256:...; get it from get_image_inventory or get_workload_security_profile). Optional severity (comma list of CRITICAL,HIGH,MEDIUM,LOW,NONE,UNKNOWN), fixable (true/false), kev (true/false), epss_min (0-1), in_use (comma list of states), tier (comma list of P0,P1,P2,Background), limit (default 25, max 100). truncated=true means more findings exist; narrow the filters. Use tier=P0,P1 for 'what should I fix first on this image'.",
    parameters: {
      type: "object",
      properties: {
        digest: str("Image digest, sha256:<64 hex>"),
        severity: str("Optional comma-separated severities: CRITICAL, HIGH, MEDIUM, LOW, NONE, UNKNOWN"),
        fixable: { type: "boolean", description: "Optional: true = only findings with a fix, false = only without" },
        kev: KEV_PARAM,
        epss_min: EPSS_PARAM,
        in_use: IN_USE_PARAM,
        tier: TIER_PARAM,
        limit: { type: "integer", description: "Max findings to return (default 25, max 100)." },
      },
      required: ["digest"],
    },
  },
  {
    name: "list_vulnerabilities",
    description:
      "List vulnerabilities affecting images in the cluster inventory, grouped by id, in tier order (P0, then not yet computed, then P1, P2, Background), most severe first within a tier (an older broker orders by severity only): id, severity, maxScore, fixable, kev, maxEpss, packages, sources, and counts of affected images, workloads, running workloads and namespaces (weakestJoin workload_tag = some matches are by tag only). Built from a summary the broker refreshes every few minutes (computedAt). Only images that have vulnerability data are counted; images never scanned are UNKNOWN and absent, so an empty list is not 'no vulnerabilities'. kev null = unknown. Each CVE has a tier (P0, P1, P2, Background: the most urgent over every affected workload container in scope), inUseState (the strongest over those workloads; unknown is potentially reachable, never unused) and workload counts by in-use state (executedWorkloads, loadedWorkloads, unknownWorkloads, notObservedWorkloads) and exposedWorkloads; the result note defines them. kguardian reports; it never applies anything. NEVER invent vulnerability ids: every CVE/GHSA id in your answer must appear in this tool's output. Filters optional: namespace, severity (comma list), kev (true/false; null rows excluded either way; kevScan 'partial' only appears with an older broker and means not every CVE was checked), epss_min (0-1), in_use (comma list), tier (comma list), limit (default 25, max 100). Use tier=P0 for 'what is most urgent in the cluster'. Follow up with explain_cve_exposure for one id.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Optional namespace: only CVEs affecting workloads in it, with counts for it"),
        severity: str("Optional comma-separated severities: CRITICAL, HIGH, MEDIUM, LOW, NONE, UNKNOWN"),
        kev: KEV_PARAM,
        epss_min: EPSS_PARAM,
        in_use: IN_USE_PARAM,
        tier: TIER_PARAM,
        limit: { type: "integer", description: "Max CVEs to return (default 25, max 100)." },
      },
      required: [],
    },
  },
  {
    name: "explain_cve_exposure",
    description:
      "Explain where one vulnerability id is present and how exposed it is: affected images (digest, repository, tags, packages with installedVersion and fixedVersions, sources, join) → the workloads and containers running or having run them (running true/false, lastSeen) → per-workload observed network exposure over the last window_hours (default 168, max 720): ingress from other namespaces, unattributed peers, public IPs and nodes, with exposed and exposedVia. exposed null = UNKNOWN (no ingress observed at all, even if there was egress: inbound UDP is not captured), never 'not exposed'; exposed false = ingress was observed (ingressFlowsObserved > 0) and none came from outside, not proof none is possible. Each workload has inUseState for the CVE's packages in its container (executed, loaded, unknown, installed_not_observed); unknown is potentially reachable, and even installed_not_observed only means not seen in the window: never describe the package as unreachable. found=false means no inventory image with vulnerability data has it, which is not proof the cluster is unaffected (unscanned images are unknown). kguardian reports; it never applies anything. NEVER invent vulnerability ids: only use the id you were given or ids that appear in tool output. Requires id (e.g. CVE-2024-3094).",
    parameters: {
      type: "object",
      properties: {
        id: str("Vulnerability id, e.g. CVE-2024-3094 or GHSA-xxxx-xxxx-xxxx"),
        window_hours: { type: "integer", description: "Optional traffic window in hours (default 168, max 720)." },
      },
      required: ["id"],
    },
  },
  {
    name: "get_image_sbom",
    description:
      "Get an image's software bill of materials: every source's SBOM (reports, each with sbomTrust and, for registry SBOMs, the attestation it came through) and the components of one of them (report): name, version, purl, type, licenses. sbomTrust, weakest first: attached-unbound, unverified, scanned (an in-cluster scan: Trivy Operator, or source node from kguardian's node catalog), verified; ONLY 'verified' may be called signed. report null = no SBOM: contents UNKNOWN. A component being listed says nothing about whether it is loaded at runtime. kguardian reports; it never applies anything. NEVER invent vulnerability ids or packages: cite only what the tools return. Requires digest (sha256:...). Optional source (trivy-operator, grype, registry or node; default: the broker's choice, Trivy Operator first, then node) and limit (default 25, max 100) — use the CLI or the UI for the full SBOM.",
    parameters: {
      type: "object",
      properties: {
        digest: str("Image digest, sha256:<64 hex>"),
        source: str("Optional SBOM source: trivy-operator, grype, registry or node"),
        limit: { type: "integer", description: "Max components to return (default 25, max 100)." },
      },
      required: ["digest"],
    },
  },
  // --- image signatures and ImageTrustPolicy (#1533 P2) -------------------
  // Every description says "verified" is not "trusted" and that unknown or
  // unavailable is never a pass.
  {
    name: "get_image_signers",
    description:
      "Get who signed one image digest, from kguardian's signature discovery (cosign signatures and Sigstore attestations, verified by the supplychain component): verdict (verified, key_signed, unsigned, invalid, unknown) with reason and reasonMeaning, trustRoot, signedVia (self, or index when the signature is on the multi-arch index), checkedAt, signers (distinct verified identities: keyless issuer + san, or a configured key's keyName + keyFingerprint), signatures and attestations (verified first; an unverified one shows its error, never a signer: a claimed identity is not a fact) and verdictMeaning. 'verified' means the signature is valid for the listed signer, NOT that the signer is trusted: never call an image trusted or safe from this tool; use explain_image_trust for what a policy accepts. key_signed means signed with a key kguardian was not given and NOT checked. unknown (including reason unrecognised_reason) and found=false (never checked) are UNKNOWN, never signed, unsigned or a pass. Report-only: kguardian never admits or blocks an image. Requires digest (sha256:...; get it from get_image_inventory or get_workload_security_profile). truncated=true means signatures or attestations were cut. Use for 'who signed image X', 'is this digest signed', 'does it have SLSA provenance'.",
    parameters: {
      type: "object",
      properties: { digest: str("Image digest, sha256:<64 hex>") },
      required: ["digest"],
    },
  },
  {
    name: "explain_image_trust",
    description:
      "Explain which ImageTrustPolicies (namespaced ImageTrustPolicy and ClusterImageTrustPolicy CRs) would deny which running workload containers and why, from the evaluator's last pass: per (policy, container) verdict Trusted, WouldDeny or Unknown with reason (unsigned, invalid, untrusted-signer, key-not-verified, attestation-missing, not-checked, namespace-unknown, broker-unavailable, broker-unauthorized, or a discovery reason such as registry_auth) and reasonMeaning, plus counts (total, wouldDeny, unknown, trusted) over every match and the policies involved; WouldDeny first. Report-only: WouldDeny means an admission controller enforcing the policy would reject it; kguardian never blocks anything. available=false (with reason: no evaluator, image trust off, token refused, unreachable) or evaluatedAt=null means UNKNOWN, never an all-clear; Unknown results are never a pass; Trusted means a policy's authority signed it, not that the image is safe. Filters optional: namespace, workload_kind and workload_name (e.g. Deployment + checkout), verdict (Trusted, WouldDeny, Unknown), limit (default 25, max 100). truncated=true means more results exist than were returned; narrow the filters. Use for 'would anything be denied if we enforced image signing', 'why would X be denied', 'which policies apply to X'. Follow up with get_image_signers for a digest's signers.",
    parameters: {
      type: "object",
      properties: {
        namespace: str("Optional namespace"),
        workload_kind: str("Optional workload kind, e.g. Deployment (with workload_name for one workload)"),
        workload_name: str("Optional workload name (not a pod name)"),
        verdict: str("Optional verdict: Trusted, WouldDeny or Unknown"),
        limit: { type: "integer", description: "Max results to return (default 25, max 100)." },
      },
      required: [],
    },
  },
];

/** Build the system-prompt tool guide from the registry — one source of truth. */
export function toolSelectionGuide(): string {
  return TOOL_DEFS.map((t) => `- ${t.name}: ${t.description}`).join("\n");
}
