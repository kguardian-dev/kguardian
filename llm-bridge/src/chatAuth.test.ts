import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";

// The chat route with CHAT_AUTH_TOKEN set. This boots the real index.ts app
// rather than a hand-built one, because the thing under test is the wiring in
// index.ts: requireBearer is already covered in mcp/auth.test.ts, and it only
// helps if it sits in front of the route that spends the provider key.
//
// CHAT_AUTH_TOKEN is read when index.ts loads, so set it before the import.
// The padding is deliberate: a token pasted into a Secret routinely carries a
// trailing newline, and the route must compare against the trimmed value.
const TOKEN = "s3cret-chat-token";
process.env.CHAT_AUTH_TOKEN = `  ${TOKEN}\n`;
delete process.env.CHAT_AUTH_REQUIRED;
const { app, chatAuthFromEnv } = await import("./index.js");

test("chatAuthFromEnv: unset or blank means no auth", () => {
  // Same rule as MCP_AUTH_TOKEN: treating "   " as a real secret would reject
  // every request with no way to satisfy the check.
  assert.deepEqual(chatAuthFromEnv({}), { token: null, error: null });
  assert.deepEqual(chatAuthFromEnv({ CHAT_AUTH_TOKEN: "" }), { token: null, error: null });
  assert.deepEqual(chatAuthFromEnv({ CHAT_AUTH_TOKEN: "   " }), { token: null, error: null });
  assert.deepEqual(chatAuthFromEnv({ CHAT_AUTH_TOKEN: " s3cret \n" }), { token: "s3cret", error: null });
});

// OpenAI-compatible provider mock. It counts requests, because the point of
// the token is that a rejected caller never reaches the provider: no key
// spent, no tool run.
let providerMock: http.Server;
let providerCalls = 0;
let appServer: http.Server;
let appURL = "";

before(async () => {
  providerMock = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      providerCalls++;
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.end(
        `data: ${JSON.stringify({
          id: "chatcmpl-1",
          object: "chat.completion.chunk",
          model: "gpt-4o",
          choices: [{ index: 0, delta: { content: "hello" }, finish_reason: "stop" }],
        })}\n\ndata: [DONE]\n\n`,
      );
    });
  });
  await new Promise<void>((resolve) => providerMock.listen(0, "127.0.0.1", resolve));

  // The providers read their env per request, so this can follow the import.
  process.env.OPENAI_API_KEY = "test-key";
  process.env.OPENAI_BASE_URL = `http://127.0.0.1:${(providerMock.address() as AddressInfo).port}/v1`;
  delete process.env.OPENAI_MODEL;
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.GOOGLE_API_KEY;
  delete process.env.GITHUB_TOKEN;

  appServer = http.createServer(app);
  await new Promise<void>((resolve) => appServer.listen(0, "127.0.0.1", resolve));
  appURL = `http://127.0.0.1:${(appServer.address() as AddressInfo).port}`;
});

after(async () => {
  await new Promise<void>((resolve) => appServer.close(() => resolve()));
  await new Promise<void>((resolve) => providerMock.close(() => resolve()));
});

beforeEach(() => {
  providerCalls = 0;
});

function chat(headers: Record<string, string> = {}, body: unknown = { message: "hi" }): Promise<Response> {
  return rawChat(headers, JSON.stringify(body));
}

function rawChat(headers: Record<string, string>, body: string): Promise<Response> {
  return fetch(`${appURL}/api/chat/stream`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body,
  });
}

// Bodies the JSON parser refuses on its own: not JSON, and over its 100kb limit.
const MALFORMED = "{not json";
const OVERSIZED = JSON.stringify({ message: "x".repeat(150 * 1024) });

test("with a token set, the chat route rejects requests that don't carry it", async () => {
  const cases: Record<string, string>[] = [
    {},
    { Authorization: "Bearer wrong-token-xxxx" },
    { Authorization: `Bearer ${TOKEN}x` },
    { Authorization: TOKEN },
    { Authorization: `Basic ${TOKEN}` },
  ];
  for (const headers of cases) {
    const res = await chat(headers);
    const body = await res.text();
    assert.equal(res.status, 401, `expected 401 for ${JSON.stringify(headers)}`);
    assert.match(res.headers.get("www-authenticate") ?? "", /^Bearer realm="kguardian-chat"$/);
    // The same body whether the token was absent, malformed or wrong.
    assert.deepEqual(JSON.parse(body), {
      error: "Unauthorized",
      details: "A bearer token is required for this endpoint",
    });
  }
  assert.equal(providerCalls, 0, "a rejected request must not reach the provider");
});

test("with a token set, the check runs before the body is validated", async () => {
  // An unauthenticated caller learns nothing about the request schema.
  const res = await chat({}, { provider: "not-a-provider" });
  await res.text();
  assert.equal(res.status, 401);
});

test("with a token set, an unauthenticated caller gets a 401 whatever its body", async () => {
  // The check runs before the body is read. Behind the parser, a caller
  // without the token got a 400 for malformed JSON and a 413 for an oversized
  // body: answers that should cost a token.
  for (const [name, body] of [["malformed", MALFORMED], ["oversized", OVERSIZED]]) {
    for (const headers of [{}, { Authorization: "Bearer wrong-token-xxxx" }] as Record<string, string>[]) {
      const res = await rawChat(headers, body);
      await res.text();
      assert.equal(res.status, 401, `expected 401 for a ${name} body with ${JSON.stringify(headers)}`);
    }
  }
  assert.equal(providerCalls, 0);
});

test("with a token set, the body is still checked once the caller is authenticated", async () => {
  const auth = { Authorization: `Bearer ${TOKEN}` };
  const malformed = await rawChat(auth, MALFORMED);
  await malformed.text();
  assert.equal(malformed.status, 400);
  const oversized = await rawChat(auth, OVERSIZED);
  await oversized.text();
  assert.equal(oversized.status, 413);
  assert.equal(providerCalls, 0);
});

test("with a token set, the correct bearer reaches the provider", async () => {
  const res = await chat({ Authorization: `Bearer ${TOKEN}` });
  const body = await res.text();
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") ?? "", /text\/event-stream/);
  assert.match(body, /event: text\ndata: \{"type":"text","delta":"hello"\}/);
  assert.match(body, /event: done\n/);
  assert.equal(providerCalls, 1);
});

test("with a token set, /health stays open", async () => {
  // The chart's liveness and readiness probes and the UI's provider gate read
  // it, and kubelet cannot send a token.
  const res = await fetch(`${appURL}/health`);
  const body = (await res.json()) as Record<string, unknown>;
  assert.equal(res.status, 200);
  assert.equal(body.status, "healthy");
  assert.equal(body.hasProvider, true);
});

// Last, because it uses up the route's 20 requests a minute.
test("with a token set, failed attempts count against the rate limit", async () => {
  // The limiter runs ahead of the bearer check, so guessing the token is
  // throttled like any other use of the route.
  let limited = false;
  for (let i = 0; i < 21 && !limited; i++) {
    const res = await chat({ Authorization: "Bearer wrong-token-xxxx" });
    await res.text();
    if (res.status === 429) limited = true;
    else assert.equal(res.status, 401);
  }
  assert.equal(limited, true, "expected a 429 within 21 failed attempts");
  // The limit is per client, not per outcome: the right token waits too.
  const res = await chat({ Authorization: `Bearer ${TOKEN}` });
  await res.text();
  assert.equal(res.status, 429);
  assert.equal(providerCalls, 0);
});
