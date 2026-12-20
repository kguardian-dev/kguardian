import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { executeInProcessTool } from "./execute.js";

// generate_seccomp_profile against the broker's real responses.
//
// GET /pod/syscalls/{name} answers with a JSON ARRAY of rows
// (docs/api-reference/endpoints/syscalls.mdx, broker pod_syscalls_by_name),
// never a bare object, and the row says nothing about how complete the
// capture was. The tier is on the pod record (GET /pod/name/{name},
// capture_level). Only a `full` capture yields a profile that is safe to
// enforce, so anything else must come back audit-only and say why.

const row = (over: Record<string, unknown> = {}) => ({
  pod_name: "web-1", pod_namespace: "prod", syscalls: "write,read,openat", arch: "x86_64", time_stamp: "2026-05-12T10:32:14.123456", ...over,
});
const pod = (over: Record<string, unknown> = {}) => ({
  pod_name: "web-1", pod_namespace: "prod", pod_ip: "10.0.0.1", node_name: "node-a", is_dead: false, capture_level: "full", ...over,
});

let server: http.Server;
// Path → JSON body, or a status code to answer with an empty body.
let routes: Record<string, unknown> = {};

before(async () => {
  server = http.createServer((req, res) => {
    const body = routes[(req.url || "").split("?")[0]];
    if (body === undefined) { res.writeHead(404); res.end(); return; }
    if (typeof body === "number") { res.writeHead(body); res.end(); return; }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  process.env.BROKER_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(async () => { await new Promise<void>((r) => server.close(() => r())); });

interface Result {
  pod_name: string;
  namespace: string | null;
  capture: { level: string; complete: boolean };
  mode: string;
  note?: string;
  profile: { defaultAction: string; architectures: string[]; syscalls: { names: string[]; action: string }[] };
}

async function generate(): Promise<Result> {
  const res = await executeInProcessTool("generate_seccomp_profile", { pod_name: "web-1" });
  assert.equal(res.isError, false, res.text);
  return JSON.parse(res.text) as Result;
}

test("the broker's array response yields a profile", async () => {
  routes = { "/pod/syscalls/web-1": [row()], "/pod/name/web-1": pod() };
  const got = await generate();
  assert.deepEqual(got.profile.architectures, ["SCMP_ARCH_X86_64"]);
  assert.deepEqual(got.profile.syscalls, [{ names: ["openat", "read", "write"], action: "SCMP_ACT_ALLOW" }]);
});

test("a full capture is the only one that yields a deny-by-default profile", async () => {
  routes = { "/pod/syscalls/web-1": [row()], "/pod/name/web-1": pod({ capture_level: "full" }) };
  const got = await generate();
  assert.deepEqual(got.capture, { level: "full", complete: true });
  assert.equal(got.mode, "enforce");
  assert.equal(got.profile.defaultAction, "SCMP_ACT_ERRNO");
  assert.equal(got.note, undefined);
  assert.deepEqual([got.pod_name, got.namespace], ["web-1", "prod"]);
});

for (const level of ["high", "medium", "low", "custom"]) {
  test(`a ${level} capture yields an audit-only profile that names the tier`, async () => {
    routes = { "/pod/syscalls/web-1": [row()], "/pod/name/web-1": pod({ capture_level: level }) };
    const got = await generate();
    assert.deepEqual(got.capture, { level, complete: false });
    assert.equal(got.mode, "audit");
    assert.equal(got.profile.defaultAction, "SCMP_ACT_LOG");
    assert.match(got.note ?? "", new RegExp(`'${level}' tier`));
    assert.match(got.note ?? "", /kguardian\.dev\/syscall-capture: full/);
    // The observed syscalls are still listed: the profile is the same one, not enforcing.
    assert.deepEqual(got.profile.syscalls[0].names, ["openat", "read", "write"]);
  });
}

test("an unknown tier is never assumed full", async () => {
  const unknown: [string, Record<string, unknown>][] = [
    ["no capture_level on the record (older controller)", { "/pod/name/web-1": pod({ capture_level: null }) }],
    ["a value that is not a tier", { "/pod/name/web-1": pod({ capture_level: "everything" }) }],
    ["no pod record", {}],
    ["the pod record cannot be read", { "/pod/name/web-1": 500 }],
    // /pod/name is keyed on the name alone: a record from another namespace
    // says nothing about the pod these syscalls came from.
    ["the record is a same-named pod in another namespace", { "/pod/name/web-1": pod({ pod_namespace: "staging", capture_level: "full" }) }],
  ];
  for (const [label, podRoute] of unknown) {
    routes = { "/pod/syscalls/web-1": [row()], ...podRoute };
    const got = await generate();
    assert.deepEqual(got.capture, { level: "unknown", complete: false }, label);
    assert.equal(got.mode, "audit", label);
    assert.equal(got.profile.defaultAction, "SCMP_ACT_LOG", label);
    assert.ok((got.note ?? "").length > 0, label);
  }
});

test("the tier is matched case-insensitively, as the UI reads it", async () => {
  routes = { "/pod/syscalls/web-1": [row()], "/pod/name/web-1": pod({ capture_level: " Full " }) };
  assert.equal((await generate()).mode, "enforce");
});

test("with several rows, the one in the pod record's namespace is used", async () => {
  // pod_syscalls is keyed on pod_name today, so the broker cannot return two
  // rows; if it ever does, the profile and the tier must be the same pod's.
  routes = {
    "/pod/syscalls/web-1": [row({ pod_namespace: "staging", syscalls: "execve" }), row({ pod_namespace: "prod", syscalls: "read" })],
    "/pod/name/web-1": pod({ pod_namespace: "prod" }),
  };
  const got = await generate();
  assert.equal(got.namespace, "prod");
  assert.deepEqual(got.profile.syscalls[0].names, ["read"]);
  assert.equal(got.mode, "enforce");
});

test("no syscall row is an error, not an empty profile", async () => {
  for (const body of [[], 404] as unknown[]) {
    routes = { "/pod/syscalls/web-1": body, "/pod/name/web-1": pod() };
    const res = await executeInProcessTool("generate_seccomp_profile", { pod_name: "web-1" });
    assert.equal(res.isError, true, JSON.stringify(body));
  }
  routes = { "/pod/syscalls/web-1": [], "/pod/name/web-1": pod() };
  const res = await executeInProcessTool("generate_seccomp_profile", { pod_name: "web-1" });
  assert.match(res.text, /no syscall data found for pod web-1/);
});

test("a response that is not an array of rows is an error", async () => {
  routes = { "/pod/syscalls/web-1": row(), "/pod/name/web-1": pod() };
  const res = await executeInProcessTool("generate_seccomp_profile", { pod_name: "web-1" });
  assert.equal(res.isError, true);
  assert.match(res.text, /expected an array/);
});

test("a row that lists no syscall is the same error whatever the tier, never an empty allow-list", async () => {
  // Under a denying default an empty allow-list stops the container; under a
  // logging one it is a profile of nothing with a note that speaks only of
  // the tier. Neither is handed back.
  for (const level of ["full", "low", null]) {
    for (const syscalls of ["", " , ,", null, 7, undefined]) {
      routes = { "/pod/syscalls/web-1": [row({ syscalls })], "/pod/name/web-1": pod({ capture_level: level }) };
      const res = await executeInProcessTool("generate_seccomp_profile", { pod_name: "web-1" });
      assert.equal(res.isError, true, `${level} ${JSON.stringify(syscalls)}`);
      assert.match(res.text, /no syscall data found for pod web-1/);
    }
  }
});

test("the pod record must be the same pod by name as well as namespace", async () => {
  // A record that is not this pod's says nothing about its tier, whichever
  // field differs or is missing.
  for (const record of [pod({ pod_name: "web-2" }), pod({ pod_name: null }), pod({ pod_name: "" })]) {
    routes = { "/pod/syscalls/web-1": [row()], "/pod/name/web-1": record };
    const got = await generate();
    assert.deepEqual([got.capture, got.mode, got.profile.defaultAction], [{ level: "unknown", complete: false }, "audit", "SCMP_ACT_LOG"], JSON.stringify(record.pod_name));
    assert.match(got.note ?? "", /are not both this pod's/);
  }
  // And a row that does not carry its pod's name cannot be matched either.
  routes = { "/pod/syscalls/web-1": [row({ pod_name: undefined })], "/pod/name/web-1": pod() };
  assert.equal((await generate()).mode, "audit");
});

test("a row and a record that agree with each other but not with the pod asked for are not that pod's", async () => {
  // Both name web-2, full tier, same namespace. The request was for web-1.
  routes = { "/pod/syscalls/web-1": [row({ pod_name: "web-2" })], "/pod/name/web-1": pod({ pod_name: "web-2", capture_level: "full" }) };
  const got = await generate();
  assert.deepEqual([got.capture, got.mode, got.profile.defaultAction], [{ level: "unknown", complete: false }, "audit", "SCMP_ACT_LOG"]);
  assert.equal(got.pod_name, "web-1");
  assert.match(got.note ?? "", /asked for web-1/);
});

test("an unknown architecture is an error in either mode", async () => {
  for (const level of ["full", "low"]) {
    routes = { "/pod/syscalls/web-1": [row({ arch: "ppc64le" })], "/pod/name/web-1": pod({ capture_level: level }) };
    const res = await executeInProcessTool("generate_seccomp_profile", { pod_name: "web-1" });
    assert.equal(res.isError, true, level);
    assert.match(res.text, /unrecognized architecture/);
  }
});
