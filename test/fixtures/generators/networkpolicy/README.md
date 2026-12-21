# G2 generator golden fixtures — network policy

Language-neutral goldens for the NetworkPolicy / CiliumNetworkPolicy generators.
The advisor Go generators are the reference; each `*.golden.yaml` is their exact
output for one scenario, and every other implementation must reproduce it. All of
them read THIS directory (there are no copies):

- advisor Go — `advisor/pkg/network` (`fixture_golden_test.go`; regenerate deliberately
  with `UPDATE_GOLDEN=1 go test ./pkg/network -run FixtureGolden`)
- broker Rust — `broker/src/netpol` (`tests.rs`, `cargo test --lib netpol`). This is the
  canonical server-side generator: the workload export bundle
  (`GET /workloads/{ns}/{kind}/{name}/export`) renders NetworkPolicy /
  CiliumNetworkPolicy through it. The plan is to retire the other copies behind that
  API.
- llm-bridge TS — `llm-bridge/src/tools/generators/networkpolicy.ts`
  (`networkpolicy.fixture.test.ts`)
- frontend TS — `frontend/src/utils/` (fixture tests alongside)

Golden parity alone does not catch a semantic error every implementation shares (the
Cilium cross-namespace bug below slipped through that way), so each implementation
should also assert Kubernetes / Cilium semantics directly; the broker's `tests.rs` does.

## How to compare

YAML serialisation differs harmlessly between emitters, so the reimplementations
compare the **parsed** policy (deep-equal, key order immaterial), never the bytes.

Some goldens carry `#` comments, which every parser drops. Those are part of the
contract too: also compare the ordered list of comment lines,
`lines.map(trim).filter(startsWith("#"))`, between output and golden. Indentation
and blank lines around comments are not compared.

## Scenarios

Inputs are defined in `fixture_golden_test.go`; the host-network ones are also
spelled out (with the resolver identities and expected YAML) in the generators
handoff so the TS ports can be written from it.

| Golden | Scenario |
|---|---|
| `standard_with_traffic`, `cilium_with_traffic` | one CIDR ingress peer, one CIDR egress peer |
| `standard_default_deny`, `cilium_default_deny` | no traffic |
| `cilium_endpoint_resolved` | peers resolve to a Service selector / pod labels |
| `standard_dualstack`, `cilium_dualstack` | IPv6 pod, mixed-family peers (/128 beside /32) |
| `standard_hostnetwork_egress_peer`, `cilium_hostnetwork_egress_peer` | Prometheus → node-exporter on two nodes (peers are `host_network: true`) + one CIDR peer |
| `standard_hostnetwork_ingress_peer`, `cilium_hostnetwork_ingress_peer` | hostNetwork ingress-nginx and a normal pod both reach web:8080 |
| `standard_hostnetwork_target`, `cilium_hostnetwork_target` | the target pod itself is `host_network: true` |
| `standard_cross_namespace_peer`, `cilium_cross_namespace_peer` | peers (a pod, a Service, ingress + egress) in namespaces other than the target's |
| `standard_hostnetwork_service_peer`, `cilium_hostnetwork_service_peer` | Prometheus → node-exporter ClusterIP whose backing pods are `host_network: true`, plus a normally-backed db ClusterIP |
| `standard_stale_ip_peer`, `cilium_stale_ip_peer` | legacy rows (no `peer_*`) from an IP whose only known holder started AFTER the flows ⇒ unattributed ipBlock/CIDR + comment, never that pod's selector |
| `standard_stored_peer_identity`, `cilium_stored_peer_identity` | rows carry `peer_kind` pod / service / node; the pod IP is NOW held by another pod ⇒ the stored identity wins |
| `standard_service_target_port`, `cilium_service_target_port` | egress to Services observed on the Service port ⇒ the backend `targetPort` (numeric ≠ port, named, digit-led name `8080-tcp`, YAML 1.1 word `on` emitted quoted, omitted, multi-port, per-protocol); host-network backed: a named targetPort resolved through the backends' container ports (disagreeing backends ⇒ each number, unresolvable ⇒ kept + comment); a port missing from `spec.ports` and a Service with no ports ⇒ kept + comment; malformed ports (`" 80"`, `0x50`, `1e2`, `+80`, `80.0`) skipped |

## Selector labels

`selector_labels.json` pins which labels a selector is built from, for the policy's
target and for a peer that resolves to a pod, and what the policy says about it:

- A usable stored workload selector (`workload_selector_labels` on the pod record,
  which the controller fills for Deployment, StatefulSet and DaemonSet pods) is the
  selector. Usable means a non-empty map of strings that names none of
  `revision_label_keys` and that the pod's own labels contain, key for key and
  value for value: a selector the pod does not carry does not select it. The policy
  then applies to every pod carrying those labels, and a header block says so and
  says where its rules came from.
- Otherwise the selector is the pod's own labels, all of them, exactly as it was
  before this file existed. Nothing is taken out: the labels left over can be
  shared with other workloads (a Job and a Deployment from one chart), and the
  policy would then restrict pods it was never generated for. The policy carries a
  `# WARNING:` instead, because such a selector stops matching when a label changes
  (`pod-template-hash` does on every rollout, issue #1494).
- A pod with no labels and no usable selector keeps what each generator always
  emitted: an empty selector in the advisor and llm-bridge (it selects the whole
  namespace), an `app: <pod name>` guess in the frontend. Both now carry a WARNING.
- A peer selected by its own labels gets a line above its rule: a `# WARNING:` when
  those labels include one of `revision_label_keys` (the rule stops matching at the
  peer's next rollout or run and the observed traffic is then denied), a plain note
  otherwise. A peer selected by a stored selector gets none.

`revision_label_keys` decides what a WARNING names and whether a stored selector is
trusted. It never changes which labels are emitted.

Each case holds the pod record as the broker serves it, the expected `selector`,
`target_comments` (the header block when the pod is the target), `peer_selector`
(`null` when the peer is pinned by its IP) and `peer_comments` (the line above the
rule). Every implementation runs each case per policy kind as the target, with one
egress row to `target_scenario` and again with nothing but self-traffic (the
deny-all path), and as an ingress peer of `peer_scenario.target`; the cases in
`peer_scenario.stored_cases` also as a peer the row names by its stored identity
(`peer_kind: pod`), from an address no pod record holds. Cilium selector keys carry
the `k8s:` prefix in the advisor and llm-bridge output. The policy name is not part
of it and stays derived from the pod name.

A `frontend` block overrides the expectation where the UI differs, in two ways. A
pod with no labels gets the `app: <pod name>` guess. And the header of a policy on
a stored selector says what the UI built the rules from: the advisor and llm-bridge
read one pod's traffic and say so, while a node in the UI is every live pod that
shares an identity, with their traffic merged, so its header gives their number and
names. The cases here are nodes of one pod; nodes of several are covered in the
frontend's own tests.

The selector notes are opt-in in every generator and on in every path a user
reaches: `PolicyService` (the CLI), the `generate_network_policy` tool handler, the
UI's editor hooks. A bare generator call emits none, so the goldens above, which
the broker also reproduces, are untouched. That is also why the cases are a table:
the broker's `every_golden_file_has_a_scenario` needs a Rust scenario for every
`*.golden.yaml` here.

- advisor Go: `advisor/pkg/network/selector_labels_fixture_test.go`, through
  `PolicyService`
- llm-bridge TS: `llm-bridge/src/tools/selectorLabels.test.ts`, through the
  `generate_network_policy` tool
- frontend TS: `frontend/src/utils/selectorLabels.fixture.test.ts`

Each of the three also asserts that every case whose selector is the pod's own
labels emits exactly those labels; that test passes against the generators as they
were before the stored selector was honoured.

The broker export is not held to this file: `profile_export.rs` picks the target's
labels itself before it calls the generator.

## Service ports → targetPort

Egress rows to a ClusterIP are recorded pre-DNAT: the controller reads the
socket, which under kube-proxy still holds the ClusterIP and the Service
`port`. NetworkPolicy and Cilium match the backend pod after translation, so
for a peer that resolves to a Service (selector or host-network backed) the
observed port is looked up in `service_spec.spec.ports` by port AND protocol
(`protocol` omitted = TCP) and replaced by its `targetPort`: a number as is,
a name as the named port, omitted (or not 1-65535 / empty) = the port.
For a Service backed by host-network pods a named targetPort is resolved
through the backends' `pod_obj.spec.containers[].ports[]` (name AND protocol,
protocol omitted = TCP) to every distinct `containerPort`, ascending: the
ipBlock / entities peer has no endpoints to resolve a name against. A name
no backend declares is unmapped. String values that YAML 1.1 reads as
boolean/null (`y`, `yes`, `n`, `no`, `on`, `off`, `true`, `false`, `null`, `~`,
any case) are emitted quoted. With
no match, or no `spec.ports`, the observed port is kept and the rule carries
`# service <ns>/svc/<name>: port <port>/<proto> could not be mapped to a targetPort; allowing the Service port as observed`,
one line per such port (port order), after any peer comment. Ingress ports
are never mapped. Every fixture Service carries its `spec.ports` (targetPort
omitted) so the older goldens stay comment-free.

Ports are parsed as decimal digits only, 1-65535; anything else skips the row.

## Peer attribution (stored identity + start-time guard)

Pod IPs are recycled, so resolving a row's peer IP against today's pod table
names whoever holds the IP now. Every row is attributed on its own and rules are
grouped by `(peer IP, identity)`:

- `peer_kind` set (broker resolved the peer at ingest): used verbatim. `pod`/`node`
  are looked up in `/pod/info` by namespace + name (+ uid when both sides have
  one); `service` must still be the Service `/svc/ip` returns. An identity that
  no longer exists is **unattributed** — the IP is never re-resolved.
- `peer_kind` null: `/svc/ip` first; else every pod record holding the IP is a
  candidate, but only one with a KNOWN `started_at` that is not after the row
  `time_stamp` qualifies — a NULL `started_at` is a ghost or Pending row and is
  never chosen (every live pod has a start within a minute of the broker
  upgrade). A dead candidate must also have been alive at flow time: its record
  `time_stamp` (last seen alive / marked dead) must be at or after the row
  `time_stamp`, else a completed Job pod would absorb every later flow on its
  recycled IP; a dead row with no `time_stamp` is excluded. Alive first, then
  newest `started_at`, then newest record.
  Candidates existed but none qualified ⇒ **unattributed**; none at all ⇒ plain
  CIDR as before. A row with no `time_stamp` (bare-IP callers) has nothing to
  compare and keeps the pre-v4 by-IP behaviour.
- **Unattributed** renders as `ipBlock` / `fromCIDR`/`toCIDR` of the observed IP
  with the comment `# unattributed peer <ip> at <time>` (`<time>` = the newest row
  `time_stamp` in the group, verbatim; omitted with " at" when none parses).

Sibling rules for one IP are ordered by identity key (`cidr`, `unattributed`,
`host:<ns>/<who>`, `sel:<ns>:k=v,...`); with one identity per IP the order is
the pre-existing IP order. Full algorithm and inputs: the v4 generators handoff.

## Default deny

`cilium_default_deny` keeps `enableDefaultDeny: {ingress: true, egress: true}` and
carries one empty rule per direction (`ingress: [{}]`, `egress: [{}]`): the CRD's
`spec` needs an `ingress` or `egress` section (`anyOf`), and the empty rule is
Cilium's documented "deny this direction" form. A policy with rules in one
direction only has no section for the other and does not restrict it.

## Cross-namespace peers

A CiliumNetworkPolicy endpoint selector with no namespace label is scoped to
the policy's own namespace, so a peer in another namespace rendered from its
labels alone matches nothing (the flow is denied). Whenever the resolved peer's
namespace (pod, Service, or backing pod) differs from the target's, the Cilium
`from/toEndpoints` selector carries `k8s:io.kubernetes.pod.namespace: <peer ns>`
beside the `k8s:`-prefixed labels. Same-namespace peers are unchanged
(`cilium_endpoint_resolved` is same-namespace and untouched); an unknown peer
namespace is left as before and logged. The NetworkPolicy generator already
emitted the `namespaceSelector` for every resolved peer.

## Host-network rendering

A pod with `spec.hostNetwork: true` shares the node IP, so a `podSelector` /
`endpointSelector` built from its labels never matches its traffic. When the
broker's `/pod/ip` record says `host_network: true` (checked before labels;
`false`/`null` ⇒ unchanged behaviour):

- **NetworkPolicy**: `ipBlock` of the observed IP (`/32`, `/128` for IPv6), no
  namespaceSelector, ports kept; comment above the rule
  `# host-network peer <ns>/<workload-or-pod> on node <node> — podSelector cannot match host traffic`.
- **Cilium**: `fromEntities`/`toEntities: [host, remote-node]` + `toPorts`. One
  entities rule per distinct port list — later peers with the same ports only add
  their comment line to it. Comment wording says `endpointSelector`.
- **Target is host-network**: body unchanged, three `# WARNING:` header lines
  pointing at CiliumClusterwideNetworkPolicy + nodeSelector.
- **Service backed by host-network pods**: after `/svc/ip` resolves a selector,
  the alive pods from `/pod/info` in the Service's namespace whose labels contain
  the selector are inspected; if any is `host_network: true` the Service is a
  host-network peer. NetworkPolicy is evaluated post-DNAT, so the rule carries
  one `ipBlock` per distinct backend pod IP (= node IP), sorted — never the
  ClusterIP — with the ports on the rule; Cilium emits the usual entities rule.
  Comment (once, above the rule) names the Service `<ns>/svc/<name>`; `<node>` is
  the sorted, deduplicated `node_name` list of those pods (`worker-1,worker-2`),
  falling back to the observed IP. No broker field is involved.

`<workload-or-pod>` is `workload_name` falling back to `pod_name`; `<node>` is
`node_name`, then `pod_obj.spec.nodeName`, then the peer IP.
