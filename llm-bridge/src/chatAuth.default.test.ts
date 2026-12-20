import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";

// The default posture: CHAT_AUTH_TOKEN unset means the chat route takes no
// token, exactly as before the variable existed. An upgrade that does not set
// it must not start answering the UI with 401s.
//
// Cleared before the import because index.ts reads the env once at module
// load.
delete process.env.CHAT_AUTH_TOKEN;
delete process.env.CHAT_AUTH_REQUIRED;
const { app } = await import("./index.js");

let providerMock: http.Server;
let appServer: http.Server;
let appURL = "";

before(async () => {
  providerMock = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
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

test("with no token set, the chat route is open", async () => {
  // No header at all, and a header the bridge has no use for (the UI's proxy
  // drops the browser's, but a direct caller may send anything).
  for (const headers of [{}, { Authorization: "Bearer anything" }] as Record<string, string>[]) {
    const res = await fetch(`${appURL}/api/chat/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify({ message: "hi" }),
    });
    const body = await res.text();
    assert.equal(res.status, 200, `expected 200 for ${JSON.stringify(headers)}`);
    assert.equal(res.headers.get("www-authenticate"), null);
    assert.match(body, /event: text\ndata: \{"type":"text","delta":"hello"\}/);
  }
});

test("with no token set, the body parser answers a bad body as before", async () => {
  // The limiter and the bearer check now run ahead of the parser. With no
  // token they pass everything on, so these answers are what they were.
  const post = (body: string) =>
    fetch(`${appURL}/api/chat/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
  const malformed = await post("{not json");
  await malformed.text();
  assert.equal(malformed.status, 400);
  const oversized = await post(JSON.stringify({ message: "x".repeat(150 * 1024) }));
  await oversized.text();
  assert.equal(oversized.status, 413);
  const invalid = await post(JSON.stringify({ provider: "openai" }));
  assert.equal(invalid.status, 400);
  assert.equal(((await invalid.json()) as Record<string, string>).error, "Invalid request format");
});

// Last, so that a regression here cannot starve the tests above of their
// share of the route's 20 requests a minute.
test("with nothing configured, the parser still answers ahead of the rate limiter", async () => {
  // Exactly what main does: express.json runs first, so a malformed body is a
  // 400 that never reaches the limiter and does not count against it. 25 of
  // them leave the next valid request its full allowance. With a chat token
  // set the order is the other way round (see chatAuth.test.ts); with none,
  // nothing about the route may differ from before the token existed.
  const post = (body: string) =>
    fetch(`${appURL}/api/chat/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
  const statuses: number[] = [];
  for (let i = 0; i < 25; i++) {
    const res = await post("{not json");
    await res.text();
    statuses.push(res.status);
  }
  assert.deepEqual(statuses, Array(25).fill(400));
  const valid = await post(JSON.stringify({ message: "hi" }));
  await valid.text();
  assert.equal(valid.status, 200);
});
