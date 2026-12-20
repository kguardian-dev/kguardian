import { test } from "node:test";
import assert from "node:assert/strict";
import {
  brokerSyscallRow, normalizeCaptureLevel, seccompForPod, seccompFromBrokerSyscalls, seccompFromSyscallRow, validateSeccompProfile,
} from "./seccomp.js";

// Regression guard (fix): the assistant's in-process seccomp generator must
// reproduce the advisor serve handler's build-then-validate behavior. An
// unrecognized CPU arch produces `architectures: []`, which the advisor's
// k8s.ValidateProfile rejects — porting the tools in-process originally dropped
// that guard, so an exotic-arch pod would get a silently-broken profile.

test("seccompFromBrokerSyscalls: unknown arch throws instead of a silent broken profile", () => {
  assert.throws(
    () => seccompFromBrokerSyscalls([{ syscalls: "read,write", arch: "ppc64le" }]),
    /unrecognized architecture/,
  );
  // Missing/empty arch is the same failure mode.
  assert.throws(() => seccompFromBrokerSyscalls([{ syscalls: "read", arch: "" }]), /unrecognized architecture/);
  assert.throws(() => seccompFromBrokerSyscalls([{ syscalls: "read" }]), /unrecognized architecture/);
});

test("seccompFromBrokerSyscalls: known arch returns a valid, sorted profile", () => {
  const x86 = seccompFromBrokerSyscalls([{ syscalls: "write,read,openat", arch: "x86_64" }]);
  assert.deepEqual(x86.architectures, ["SCMP_ARCH_X86_64"]);
  assert.equal(x86.defaultAction, "SCMP_ACT_ERRNO");
  assert.deepEqual(x86.syscalls[0].names, ["openat", "read", "write"]);

  // The OCI name. SCMP_ARCH_ARM64 is the spelling runc rejects.
  const arm = seccompFromBrokerSyscalls([{ syscalls: "read", arch: "aarch64" }]);
  assert.deepEqual(arm.architectures, ["SCMP_ARCH_AARCH64"]);
});

test("validateSeccompProfile: mirrors advisor ValidateProfile conditions", () => {
  assert.throws(
    () => validateSeccompProfile({ defaultAction: "", architectures: ["SCMP_ARCH_X86_64"], syscalls: [{ names: ["read"], action: "SCMP_ACT_ALLOW" }] }),
    /default action is required/,
  );
  assert.throws(
    () => validateSeccompProfile({ defaultAction: "SCMP_ACT_ERRNO", architectures: [], syscalls: [{ names: ["read"], action: "SCMP_ACT_ALLOW" }] }),
    /unrecognized architecture/,
  );
  assert.throws(
    () => validateSeccompProfile({ defaultAction: "SCMP_ACT_ERRNO", architectures: ["SCMP_ARCH_X86_64"], syscalls: [] }),
    /at least one syscall rule/,
  );
});

// The rules-array check counts one, not zero, for the profile that matters:
// a single rule with an empty `names` list. Under a denying defaultAction
// that permits nothing at all, and the container never starts, because the
// filter is installed before execve. Reachable straight from a broker
// row of `{ syscalls: "", arch: "x86_64" }`, and an MCP tool's output
// may be applied without a person reading it.
test("rejects a denying default that allows no syscall by name", () => {
  assert.throws(
    () => validateSeccompProfile({
      defaultAction: "SCMP_ACT_ERRNO",
      architectures: ["SCMP_ARCH_X86_64"],
      syscalls: [{ names: [], action: "SCMP_ACT_ALLOW" }],
    }),
    /no rule allows any syscall/,
  );
});

test("rejects it via the broker-response path too", () => {
  assert.throws(
    () => seccompFromBrokerSyscalls([{ syscalls: "", arch: "x86_64" }]),
    /no rule allows any syscall/,
  );
});

test("accepts a denying default once one rule allows something", () => {
  assert.doesNotThrow(() =>
    seccompFromBrokerSyscalls([{ syscalls: "read,write", arch: "x86_64" }]),
  );
});

// A permissive default with an empty rule is a no-op rather than a trap, so
// the check must not fire: audit-only profiles legitimately allow nothing by
// name and still let the workload run.
test("accepts a permissive default with an empty rule", () => {
  assert.doesNotThrow(() =>
    validateSeccompProfile({
      defaultAction: "SCMP_ACT_LOG",
      architectures: ["SCMP_ARCH_X86_64"],
      syscalls: [{ names: [], action: "SCMP_ACT_ALLOW" }],
    }),
  );
});

// ---- The broker's /pod/syscalls shape -----------------------------------------
//
// GET /pod/syscalls/{name} answers with an ARRAY of rows. Reading it as a bare
// object left syscalls and arch empty, so against a real broker every call
// failed with "unrecognized architecture"; only the object-shaped contract
// fixture made the tool look as if it worked.

test("brokerSyscallRow: the response is an array of rows", () => {
  const row = { pod_name: "web-1", pod_namespace: "prod", syscalls: "read", arch: "x86_64" };
  assert.equal(brokerSyscallRow([row]), row);
  assert.equal(brokerSyscallRow([]), null);
  // Non-records in the array are skipped, not read as rows.
  assert.equal(brokerSyscallRow([null, "x", row]), row);
});

test("brokerSyscallRow: anything but an array is refused, the old object shape included", () => {
  for (const bad of [{ syscalls: "read", arch: "x86_64" }, null, undefined, "read", 7]) {
    assert.throws(() => brokerSyscallRow(bad), /expected an array of rows/, JSON.stringify(bad));
  }
  assert.throws(() => seccompFromBrokerSyscalls({ syscalls: "read", arch: "x86_64" }), /expected an array of rows/);
  assert.throws(() => seccompFromBrokerSyscalls([]), /no syscall row/);
});

test("brokerSyscallRow: with several rows the given namespace wins, else the first", () => {
  const staging = { pod_name: "web-1", pod_namespace: "staging", syscalls: "execve", arch: "x86_64" };
  const prod = { pod_name: "web-1", pod_namespace: "prod", syscalls: "read", arch: "x86_64" };
  assert.equal(brokerSyscallRow([staging, prod], "prod"), prod);
  assert.equal(brokerSyscallRow([staging, prod], "dev"), staging);
  assert.equal(brokerSyscallRow([staging, prod]), staging);
});

test("seccompFromSyscallRow: the default action can be replaced, and is still validated", () => {
  const row = { syscalls: "read", arch: "x86_64" };
  assert.equal(seccompFromSyscallRow(row).defaultAction, "SCMP_ACT_ERRNO");
  assert.equal(seccompFromSyscallRow(row, "SCMP_ACT_LOG").defaultAction, "SCMP_ACT_LOG");
  // Nothing recorded: a trap under a denying default, a no-op under a logging one.
  assert.throws(() => seccompFromSyscallRow({ syscalls: "", arch: "x86_64" }), /no rule allows any syscall/);
  assert.deepEqual(seccompFromSyscallRow({ syscalls: "", arch: "x86_64" }, "SCMP_ACT_LOG").syscalls, [{ names: [], action: "SCMP_ACT_ALLOW" }]);
  assert.throws(() => seccompFromSyscallRow({ syscalls: "read", arch: "ppc64le" }, "SCMP_ACT_LOG"), /unrecognized architecture/);
});

// ---- Capture completeness ------------------------------------------------------

test("normalizeCaptureLevel: the five tiers, anything else unknown", () => {
  for (const tier of ["full", "high", "medium", "low", "custom"]) assert.equal(normalizeCaptureLevel(tier), tier);
  assert.equal(normalizeCaptureLevel(" FULL "), "full");
  for (const other of [null, undefined, "", "unknown", "everything", 1, true, {}]) {
    assert.equal(normalizeCaptureLevel(other), "unknown", JSON.stringify(other));
  }
});

test("seccompForPod: deny-by-default only for a full capture of the same pod", () => {
  const rows = [{ pod_name: "web-1", pod_namespace: "prod", syscalls: "write,read", arch: "x86_64" }];
  const record = (over: Record<string, unknown> = {}) => ({ pod_name: "web-1", pod_namespace: "prod", capture_level: "full", ...over });

  assert.deepEqual(seccompForPod("web-1", rows, record()), {
    pod_name: "web-1", namespace: "prod", capture: { level: "full", complete: true }, mode: "enforce",
    profile: { defaultAction: "SCMP_ACT_ERRNO", architectures: ["SCMP_ARCH_X86_64"], syscalls: [{ names: ["read", "write"], action: "SCMP_ACT_ALLOW" }] },
  });

  const low = seccompForPod("web-1", rows, record({ capture_level: "low" }));
  assert.deepEqual([low.capture, low.mode, low.profile.defaultAction], [{ level: "low", complete: false }, "audit", "SCMP_ACT_LOG"]);
  assert.match(low.note ?? "", /^Syscalls for this pod were captured at the 'low' tier/);

  // Not the same pod, or not a record at all: the tier is unknown.
  for (const pod of [null, undefined, "full", [record()], record({ pod_namespace: "staging" }), record({ pod_namespace: null }), record({ capture_level: undefined })]) {
    const got = seccompForPod("web-1", rows, pod);
    assert.deepEqual([got.capture, got.mode, got.profile.defaultAction], [{ level: "unknown", complete: false }, "audit", "SCMP_ACT_LOG"], JSON.stringify(pod));
    assert.ok(got.note);
  }
  // A row with no namespace cannot be matched to a record either.
  const anon = seccompForPod("web-1", [{ pod_name: "web-1", syscalls: "read", arch: "x86_64" }], record());
  assert.deepEqual([anon.namespace, anon.mode], [null, "audit"]);
  // Nor can one whose name differs from the record's, or is missing on either side.
  for (const [row, pod] of [
    [{ ...rows[0], pod_name: "web-2" }, record()],
    [{ ...rows[0], pod_name: undefined }, record()],
    [rows[0], record({ pod_name: "web-2" })],
    [rows[0], record({ pod_name: undefined })],
  ] as const) {
    const got = seccompForPod("web-1", [row], pod);
    assert.deepEqual([got.capture.level, got.mode], ["unknown", "audit"], JSON.stringify([row.pod_name, pod.pod_name]));
    assert.match(got.note ?? "", /^The pod record and the syscall row kguardian holds are not both this pod's/);
  }
});

test("seccompForPod: the row and the record must both be the pod that was asked for", () => {
  const rowFor = (name: string) => [{ pod_name: name, pod_namespace: "prod", syscalls: "read", arch: "x86_64" }];
  const recordFor = (name: string) => ({ pod_name: name, pod_namespace: "prod", capture_level: "full" });
  assert.equal(seccompForPod("web-1", rowFor("web-1"), recordFor("web-1")).mode, "enforce");
  // Agreeing with each other is not enough.
  const other = seccompForPod("web-1", rowFor("web-2"), recordFor("web-2"));
  assert.deepEqual([other.capture.level, other.mode, other.profile.defaultAction], ["unknown", "audit", "SCMP_ACT_LOG"]);
  assert.match(other.note ?? "", /asked for web-1/);
});

test("seccompForPod: a row that lists no syscall is an error in either mode", () => {
  for (const level of ["full", "low", undefined]) {
    for (const syscalls of ["", ",", undefined, 7]) {
      assert.throws(
        () => seccompForPod("web-1", [{ pod_name: "web-1", pod_namespace: "prod", syscalls, arch: "x86_64" }], { pod_name: "web-1", pod_namespace: "prod", capture_level: level }),
        /no syscall data found for pod web-1/, `${level} ${JSON.stringify(syscalls)}`,
      );
    }
  }
});

test("seccompForPod: no row is an error that names the pod", () => {
  assert.throws(() => seccompForPod("web-1", [], { pod_name: "web-1" }), /no syscall data found for pod web-1/);
});
