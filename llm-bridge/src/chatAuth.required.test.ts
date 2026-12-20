import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";

// Chat auth settings the bridge must not run with:
//
//   - CHAT_AUTH_REQUIRED set and no token. The chart sets the flag when it
//     wires a Secret, so a Secret holding an empty value stops the pod
//     instead of serving the route open to an operator who opted in.
//   - A token that cannot travel in an Authorization header. No client could
//     ever present it, and the UI's proxy cannot send it.
//
// "Must not run" is tested three ways: the pure parser, the real process
// (which has to exit before it listens), and the app object itself, which
// refuses the route if something serves it anyway.

// Read when index.ts loads, so set before the import. What the import writes
// to stderr is kept: the reason has to reach the log even when the app is
// only imported, because the 503 the route then answers points there.
const logged: string[] = [];
const consoleError = console.error;
console.error = (...args: unknown[]) => {
  logged.push(args.join(" "));
};
process.env.CHAT_AUTH_REQUIRED = "true";
process.env.CHAT_AUTH_TOKEN = "   ";
const { app, chatAuthFromEnv } = await import("./index.js");
console.error = consoleError;

const UNUSABLE = [
  "tok-\u2713-en",
  "tok\nen",
  "tok en",
  "tok\ten",
  "t\u00f6ken",
  "tok\u0000en",
  "tok\u007fen",
  // Legal characters, but too long to fit in a request's headers: both ends
  // would start and every request would then be refused with a 431.
  "a".repeat(1025),
  "a".repeat(20_000),
];

test("chatAuthFromEnv: CHAT_AUTH_REQUIRED without a token is an error", () => {
  for (const env of [
    { CHAT_AUTH_REQUIRED: "true" },
    { CHAT_AUTH_REQUIRED: "1", CHAT_AUTH_TOKEN: "" },
    { CHAT_AUTH_REQUIRED: " TRUE \n", CHAT_AUTH_TOKEN: "   " },
  ]) {
    const { token, error } = chatAuthFromEnv(env);
    assert.equal(token, null);
    assert.match(error ?? "", /CHAT_AUTH_REQUIRED/);
    assert.match(error ?? "", /CHAT_AUTH_TOKEN/);
  }
});

test("chatAuthFromEnv: CHAT_AUTH_REQUIRED with a token, or not set, changes nothing", () => {
  assert.deepEqual(chatAuthFromEnv({ CHAT_AUTH_REQUIRED: "true", CHAT_AUTH_TOKEN: " s3cret \n" }), {
    token: "s3cret",
    error: null,
  });
  // Anything but true/1 leaves the flag off, and blank then still means open.
  for (const flag of [undefined, "", "  ", "false", "0", "yes", "on"]) {
    assert.deepEqual(chatAuthFromEnv({ CHAT_AUTH_REQUIRED: flag, CHAT_AUTH_TOKEN: "  " }), {
      token: null,
      error: null,
    });
  }
});

test("chatAuthFromEnv: a token that is not printable ASCII without spaces is an error", () => {
  for (const value of UNUSABLE) {
    const { token, error } = chatAuthFromEnv({ CHAT_AUTH_TOKEN: value });
    assert.equal(token, null, `expected ${JSON.stringify(value)} to be refused`);
    assert.match(error ?? "", /CHAT_AUTH_TOKEN/);
    // The message names the variable and never repeats the secret.
    assert.equal((error ?? "").includes(value), false);
  }
  // What `openssl rand` produces in hex and base64, ordinary punctuation, and
  // the longest token allowed.
  for (const value of ["9f2c4e", "q83vEjRWeJq/+a8=", "s3cret!_chat-token.~#$%&*", "a".repeat(1024)]) {
    assert.deepEqual(chatAuthFromEnv({ CHAT_AUTH_TOKEN: value }), { token: value, error: null });
  }
});

// The real process. Resolves when it exits, or when it reports that it is
// listening (it is then stopped), whichever comes first.
interface Outcome {
  code: number | null;
  listening: boolean;
  stdout: string;
  stderr: string;
}

const bridgeRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function startBridge(env: Record<string, string>): Promise<Outcome> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, ["--import", "tsx", "src/index.ts"], {
      cwd: bridgeRoot,
      // PORT=0: any free port, so a run that does start never collides.
      env: { PATH: process.env.PATH ?? "", PORT: "0", ...env },
    });
    let stdout = "";
    let stderr = "";
    let listening = false;
    const giveUp = setTimeout(() => child.kill("SIGKILL"), 20_000);
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
      if (!listening && /Chat endpoint:/.test(stdout)) {
        listening = true;
        child.kill("SIGTERM");
      }
    });
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", fail);
    child.on("exit", (code) => {
      clearTimeout(giveUp);
      done({ code, listening, stdout, stderr });
    });
  });
}

test("the bridge refuses to start when CHAT_AUTH_REQUIRED is set and the token is empty", { timeout: 60_000 }, async () => {
  for (const token of ["", "   \n"]) {
    const run = await startBridge({ CHAT_AUTH_REQUIRED: "true", CHAT_AUTH_TOKEN: token });
    assert.equal(run.listening, false, "the bridge must not start listening");
    assert.equal(run.code, 1);
    assert.match(run.stderr, /\[error\] CHAT_AUTH_REQUIRED is set but CHAT_AUTH_TOKEN is empty/);
    assert.doesNotMatch(run.stdout, /listening/);
  }
});

test("the bridge refuses to start on a token that cannot go in a header, without printing it", { timeout: 60_000 }, async () => {
  for (const token of ["tok-\u2713-en", "tok-".repeat(5_000)]) {
    const run = await startBridge({ CHAT_AUTH_TOKEN: token });
    assert.equal(run.listening, false, "the bridge must not start listening");
    assert.equal(run.code, 1);
    assert.match(run.stderr, /\[error\] CHAT_AUTH_TOKEN /);
    assert.doesNotMatch(run.stdout + run.stderr, /tok-/);
    // Said once, not once on load and again on exit.
    assert.equal(run.stderr.split("[error]").length - 1, 1);
  }
});

test("the bridge starts with CHAT_AUTH_REQUIRED and a usable token, and without either", { timeout: 60_000 }, async () => {
  const guarded = await startBridge({ CHAT_AUTH_REQUIRED: "true", CHAT_AUTH_TOKEN: "s3cret-chat-token\n" });
  assert.equal(guarded.listening, true, guarded.stderr);
  assert.match(guarded.stdout, /Chat endpoint: \/api\/chat\/stream \(auth: bearer token required\)/);

  const open = await startBridge({});
  assert.equal(open.listening, true, open.stderr);
  assert.match(open.stdout, /Chat endpoint: \/api\/chat\/stream \(auth: none;/);
});

// And the app object, imported above with the flag set and a blank token:
// if something serves it without going through startServer, the route must
// still be closed rather than open.
let providerCalls = 0;
let providerMock: http.Server;
let appServer: http.Server;
let appURL = "";

before(async () => {
  providerMock = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      providerCalls++;
      res.writeHead(500).end();
    });
  });
  await new Promise<void>((done) => providerMock.listen(0, "127.0.0.1", done));
  process.env.OPENAI_API_KEY = "test-key";
  process.env.OPENAI_BASE_URL = `http://127.0.0.1:${(providerMock.address() as AddressInfo).port}/v1`;

  appServer = http.createServer(app);
  await new Promise<void>((done) => appServer.listen(0, "127.0.0.1", done));
  appURL = `http://127.0.0.1:${(appServer.address() as AddressInfo).port}`;
});

after(async () => {
  await new Promise<void>((done) => appServer.close(() => done()));
  await new Promise<void>((done) => providerMock.close(() => done()));
});

test("an app loaded with an unusable chat auth setting refuses the chat route", async () => {
  for (const headers of [{}, { Authorization: "Bearer anything" }] as Record<string, string>[]) {
    const res = await fetch(`${appURL}/api/chat/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify({ message: "hi" }),
    });
    assert.equal(res.status, 503);
    const body = (await res.json()) as Record<string, string>;
    assert.equal(body.error, "Chat is unavailable");
    // Says where to look, not what is wrong: the caller is unauthenticated.
    assert.equal(body.details, "See the llm-bridge log");
    assert.doesNotMatch(JSON.stringify(body), /CHAT_AUTH/);
  }
  assert.equal(providerCalls, 0);
  // And the log it points to has the reason, once, although nothing here
  // went through startServer.
  assert.deepEqual(
    logged.filter((line) => line.includes("CHAT_AUTH")),
    [
      "[error] CHAT_AUTH_REQUIRED is set but CHAT_AUTH_TOKEN is empty, so the chat route would take no token. " +
        "Put a token in CHAT_AUTH_TOKEN (check the value of the Secret it is read from), " +
        "or unset CHAT_AUTH_REQUIRED to serve the route without one.",
    ],
  );
});
