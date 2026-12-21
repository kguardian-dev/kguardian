// In-process seccomp profile generator. The assistant generates seccomp
// profiles itself instead of proxying to the advisor service, so the advisor
// Deployment can be retired. This is the same pure function as the frontend's
// buildSeccompProfile (frontend/src/utils/seccompProfileGenerator.ts) and the
// advisor Go BuildSeccompProfile — all three are locked to the shared G2
// fixtures (test/fixtures/generators/seccomp), which is what guarantees one
// behavior everywhere without a shared build (the per-package Docker contexts
// make a monorepo workspace deploy-risky).

export interface SeccompProfile {
  defaultAction: string;
  architectures: string[];
  syscalls: { names: string[]; action: string }[];
}

// Rust std::env::consts::ARCH (controller/src/syscall.rs) → seccomp arch tokens.
// Values are the OCI runtime-spec names, which is what runc validates against:
// aarch64 is SCMP_ARCH_AARCH64. SCMP_ARCH_ARM64 is not an OCI name, and a
// profile carrying it fails every pod that references it.
const SECCOMP_ARCHITECTURES: Record<string, string[]> = {
  x86_64: ["SCMP_ARCH_X86_64"],
  aarch64: ["SCMP_ARCH_AARCH64"],
};

/** Allow-list exactly the observed syscalls, deny the rest. Pure; the allow
 *  rule is always emitted so the shape is stable even with no syscalls. */
export function buildSeccompProfile(syscalls: string[], arch: string): SeccompProfile {
  return {
    defaultAction: "SCMP_ACT_ERRNO",
    architectures: SECCOMP_ARCHITECTURES[arch] ?? [],
    syscalls: [{ names: [...syscalls].sort(), action: "SCMP_ACT_ALLOW" }],
  };
}

/**
 * Actions that let a syscall through; everything else blocks it, including
 * SCMP_ACT_NOTIFY, which returns ENOSYS with no supervisor attached.
 * Unrecognised actions fail safe: an action added in future makes this
 * reject a profile rather than pass one it does not understand.
 *
 * Comparison is exact, so a lowercased action is a false rejection
 * rather than a false acceptance. That is the safe direction, but see
 * the error text below: the message names the symptom.
 */
const PERMISSIVE_ACTIONS: ReadonlySet<string> = new Set(["SCMP_ACT_ALLOW", "SCMP_ACT_LOG"]);

/** Reject a profile that would be unusable if applied — a faithful port of the
 *  advisor's k8s.ValidateProfile (pkg/k8s/seccomp.go), which the retired
 *  advisor serve handler ran after building. Without it an unrecognized `arch`
 *  yields `architectures: []` and the generator would silently hand back a
 *  broken profile (its own comment warned "the MCP generate_seccomp_profile
 *  tool silently returns a broken profile"). Throw a clear, actionable error
 *  instead so the tool surfaces it rather than emitting a no-op profile. */
export function validateSeccompProfile(profile: SeccompProfile): void {
  if (!profile.defaultAction) {
    throw new Error("seccomp profile is invalid: default action is required");
  }
  if (profile.architectures.length === 0) {
    throw new Error(
      `seccomp profile is invalid: unrecognized architecture — no seccomp arch mapping (supported: ${Object.keys(SECCOMP_ARCHITECTURES).join(", ")})`,
    );
  }
  if (profile.syscalls.length === 0) {
    throw new Error("seccomp profile is invalid: at least one syscall rule is required");
  }
  // Counts RULES, and buildSeccompProfile always emits exactly one, so the
  // check above never fires for the profile that matters: a rule whose
  // `names` list is empty. Under a denying defaultAction that permits
  // nothing, which stops the container before its entrypoint runs.
  //
  // Reached directly from a broker response here: `{ syscalls: "", arch:
  // "x86_64" }` yields names: [] with a recognised architecture. That
  // makes it worse than the editor case, because an MCP tool's output may
  // be applied by an agent without a person reading the YAML.
  //
  // Only meaningful when the default denies; a permissive default with an
  // empty rule is a no-op.
  if (!PERMISSIVE_ACTIONS.has(profile.defaultAction)) {
    const permits = profile.syscalls.some(
      (rule) => PERMISSIVE_ACTIONS.has(rule.action) && (rule.names?.length ?? 0) > 0,
    );
    if (!permits) {
      throw new Error(
        `seccomp profile is invalid: defaultAction is ${profile.defaultAction} and no rule allows any syscall, so every syscall would be denied and the container could not start. Action names are matched exactly, so check for a case or spelling mismatch before adding syscalls.`,
      );
    }
  }
}

/** One row of the broker's GET /pod/syscalls/{name} response. */
export interface BrokerSyscallRow { pod_name?: unknown; pod_namespace?: unknown; syscalls?: unknown; arch?: unknown }

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The row to build from in a broker GET /pod/syscalls/{name} response, or
 *  null when it holds none. The broker answers with a JSON ARRAY of rows
 *  (pod_syscalls_by_name loads a Vec), as the advisor and the frontend read
 *  it; a bare object was only ever the shape of a test fixture, and reading
 *  the array as one left `syscalls` and `arch` empty, so every call failed
 *  with "unrecognized architecture". pod_syscalls is keyed on pod_name, so
 *  there is at most one row today. Should there ever be more, the one in
 *  `namespace` (the pod record's) wins, else the first, as the advisor
 *  takes it. Anything that is not an array throws. */
export function brokerSyscallRow(data: unknown, namespace?: string): BrokerSyscallRow | null {
  if (!Array.isArray(data)) {
    throw new Error("unexpected /pod/syscalls response: expected an array of rows");
  }
  const rows = data.filter(isRecord) as BrokerSyscallRow[];
  return rows.find((r) => namespace !== undefined && r.pod_namespace === namespace) ?? rows[0] ?? null;
}

/** The syscall names a row lists: comma-split matching the advisor, empty
 *  entries dropped. None when `syscalls` is empty or not a string. */
function syscallNames(row: BrokerSyscallRow): string[] {
  const raw = typeof row.syscalls === "string" ? row.syscalls : "";
  return raw.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
}

/** Build a profile from one /pod/syscalls row ({ syscalls: "a,b,c", arch }).
 *  Comma-split matching the advisor, empty entries dropped. Validated before
 *  return so an unknown arch errors instead of producing a silently unusable
 *  profile (mirrors the advisor build-then-validate flow). `defaultAction`
 *  replaces the generator's SCMP_ACT_ERRNO for an audit-only profile. */
export function seccompFromSyscallRow(row: BrokerSyscallRow, defaultAction?: string): SeccompProfile {
  const arch = typeof row.arch === "string" ? row.arch : "";
  const built = buildSeccompProfile(syscallNames(row), arch);
  const profile = defaultAction ? { ...built, defaultAction } : built;
  validateSeccompProfile(profile);
  return profile;
}

/** Build the deny-by-default profile from a broker /pod/syscalls response. */
export function seccompFromBrokerSyscalls(data: unknown): SeccompProfile {
  const row = brokerSyscallRow(data);
  if (!row) throw new Error("the broker returned no syscall row");
  return seccompFromSyscallRow(row);
}

// ---- Capture completeness -----------------------------------------------------
//
// A profile is an allow-list: what it does not name is denied. The controller
// traces syscalls at one of five tiers and only `full` records every syscall
// (docs/concepts/seccomp-profiles.mdx), so a profile built from any other
// tier denies syscalls the workload makes. /pod/syscalls says nothing about
// the tier; it is on the pod record (pod_details.capture_level), which is
// where the UI reads it (frontend utils/seccompCapture.ts). As there and in
// the broker's export, a tier that is missing or unrecognised is never
// assumed full, and a capture that is not full gets an audit-only profile:
// SCMP_ACT_LOG logs what is not listed and blocks nothing.
//
// One gap cannot be closed here. pod_syscalls is keyed on the pod name and
// the broker replaces a row's list with each batch, so after a pod is
// re-created under the same name (a StatefulSet pod, say) at a higher tier
// its record reads `full` while the row still holds the previous pod's list,
// until the new pod's first batch arrives. Neither response says which pod
// the list came from.

/** Capture tiers as the controller, chart and broker spell them; `unknown`
 *  when there is no tier on record. */
export type CaptureLevel = "full" | "high" | "medium" | "low" | "custom" | "unknown";

const CAPTURE_TIERS: ReadonlySet<string> = new Set(["full", "high", "medium", "low", "custom"]);

export function normalizeCaptureLevel(raw: unknown): CaptureLevel {
  const v = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return CAPTURE_TIERS.has(v) ? (v as CaptureLevel) : "unknown";
}

/** What generate_seccomp_profile returns, as JSON. */
export interface SeccompToolResult {
  pod_name: string;
  namespace: string | null;
  /** The tier the pod's syscalls were captured at; complete only for `full`. */
  capture: { level: CaptureLevel; complete: boolean };
  /** `enforce`: profile.defaultAction denies (SCMP_ACT_ERRNO). `audit`: it
   *  logs (SCMP_ACT_LOG). The broker's export modes, same meaning. */
  mode: "enforce" | "audit";
  /** Why the profile is audit-only and how to get an enforcing one. */
  note?: string;
  profile: SeccompProfile;
}

const AUDIT_ACTION = "SCMP_ACT_LOG";

const nonEmptyString = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);

/**
 * The tool result for a pod: its profile and how complete the capture behind
 * it was. `syscalls` is the broker's /pod/syscalls/{name} response, `pod` its
 * /pod/name/{name} record (null when it could not be read). Deny-by-default
 * only when the row and the record are both the pod that was asked for (its
 * name on both, and one namespace: /pod/name is keyed on the name alone) and
 * the record says `full`. A row that lists no syscall is
 * an error in either mode: an allow-list of nothing is not a profile of the
 * pod, whatever its default action.
 */
export function seccompForPod(podName: string, syscalls: unknown, pod: unknown): SeccompToolResult {
  const record = isRecord(pod) ? pod : null;
  const recordName = nonEmptyString(record?.pod_name);
  const recordNamespace = nonEmptyString(record?.pod_namespace);
  const row = brokerSyscallRow(syscalls, recordNamespace);
  if (!row || syscallNames(row).length === 0) throw new Error(`no syscall data found for pod ${podName}`);
  const rowName = nonEmptyString(row.pod_name);
  const namespace = nonEmptyString(row.pod_namespace) ?? null;

  let level: CaptureLevel = "unknown";
  let why: string;
  if (!record) {
    why = "kguardian could not read a pod record for this pod, so the tier its syscalls were captured at is unknown";
  } else if (recordName !== podName || rowName !== podName || !recordNamespace || recordNamespace !== namespace) {
    why = `The pod record and the syscall row kguardian holds are not both this pod's (the record is ${recordNamespace ?? "unknown"}/${recordName ?? "unknown"}, the syscalls are from ${namespace ?? "unknown"}/${rowName ?? "unknown"}, asked for ${podName}), so this pod's capture tier is unknown`;
  } else {
    level = normalizeCaptureLevel(record.capture_level);
    why = level === "unknown"
      ? "The pod record carries no capture tier (a controller that predates tiers writes none), so the capture cannot be shown to be complete"
      : `Syscalls for this pod were captured at the '${level}' tier, which does not record every syscall`;
  }

  const capture = { level, complete: level === "full" };
  const base = { pod_name: podName, namespace, capture };
  if (capture.complete) return { ...base, mode: "enforce", profile: seccompFromSyscallRow(row) };
  return {
    ...base,
    mode: "audit",
    note: `${why}. An allow-list built from an incomplete capture blocks syscalls the workload makes, so this profile is audit-only: its defaultAction is ${AUDIT_ACTION}, which logs syscalls that are not listed and blocks nothing. For a profile that is safe to enforce, capture this pod at the full tier (pod-template annotation kguardian.dev/syscall-capture: full, or the Helm value syscalls.captureLevel=full), let the workload run, and generate again.`,
    profile: seccompFromSyscallRow(row, AUDIT_ACTION),
  };
}
