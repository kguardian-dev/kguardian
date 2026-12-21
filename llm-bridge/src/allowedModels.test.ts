import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";

// The caller of /api/chat/stream may name the model, and the bridge passes it
// to the provider with the operator's API key. ALLOWED_MODELS is the optional
// list of ids a caller may name. These tests boot the real app, because the
// check only helps if it sits in front of the provider call.
//
// ALLOWED_MODELS is read per request, like the provider keys, so the tests
// set it as they go; it is cleared here in case the shell exports one.
delete process.env.ALLOWED_MODELS;
const { app, allowedModelsFromEnv } = await import("./index.js");

test("allowedModelsFromEnv: unset or blank means any model", () => {
  assert.equal(allowedModelsFromEnv({}), null);
  assert.equal(allowedModelsFromEnv({ ALLOWED_MODELS: "" }), null);
  assert.equal(allowedModelsFromEnv({ ALLOWED_MODELS: "   " }), null);
  // Separators alone are not a list: an empty allowlist would refuse every
  // request that names a model, which nobody sets on purpose with " , ".
  assert.equal(allowedModelsFromEnv({ ALLOWED_MODELS: " , ,\n" }), null);
});

test("allowedModelsFromEnv: a comma-separated list, trimmed, exact and case-sensitive", () => {
  const allowed = allowedModelsFromEnv({ ALLOWED_MODELS: " gpt-4o , my-team/llama-3.3-70b,,gpt-4o\n" });
  assert.deepEqual([...(allowed ?? [])], ["gpt-4o", "my-team/llama-3.3-70b"]);
  assert.equal(allowed?.has("gpt-4o"), true);
  assert.equal(allowed?.has("GPT-4o"), false);
  assert.equal(allowed?.has("gpt-4o-mini"), false, "an entry is a whole id, not a prefix");
});

// OpenAI-compatible provider mock that records the model each request asked
// for. A refused request must never get this far.
let providerMock: http.Server;
let requestedModels: string[] = [];
let appServer: http.Server;
let appURL = "";

before(async () => {
  providerMock = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      requestedModels.push(JSON.parse(raw).model);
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
  requestedModels = [];
  delete process.env.ALLOWED_MODELS;
  delete process.env.OPENAI_MODEL;
});

function chat(payload: Record<string, unknown>): Promise<Response> {
  return fetch(`${appURL}/api/chat/stream`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message: "hi", ...payload }),
  });
}

test("with no allowlist, the caller's model is passed through as before", async () => {
  const res = await chat({ model: "some-gateway/any-model:v2" });
  await res.text();
  assert.equal(res.status, 200);
  assert.deepEqual(requestedModels, ["some-gateway/any-model:v2"]);
});

test("with an allowlist, a model that is not on it is refused with a 400", async () => {
  process.env.ALLOWED_MODELS = "gpt-4o-mini, my-team/llama-3.3-70b";

  for (const model of ["gpt-4o", "o1-pro", "GPT-4O-MINI", "gpt-4o-mini-2024-07-18"]) {
    const res = await chat({ model });
    assert.equal(res.status, 400, `expected 400 for ${model}`);
    assert.match(res.headers.get("content-type") ?? "", /application\/json/);
    const body = (await res.json()) as Record<string, string>;
    assert.equal(body.error, "Model not allowed");
    // Names the model that was refused, not the ones that would be accepted.
    assert.match(body.details, new RegExp(`"${model}"`));
    assert.doesNotMatch(body.details, /llama/);
  }
  assert.deepEqual(requestedModels, [], "a refused request must not reach the provider");
});

test("with an allowlist, a model on it is passed to the provider", async () => {
  process.env.ALLOWED_MODELS = "gpt-4o-mini, my-team/llama-3.3-70b";

  const res = await chat({ model: "my-team/llama-3.3-70b" });
  await res.text();
  assert.equal(res.status, 200);
  assert.deepEqual(requestedModels, ["my-team/llama-3.3-70b"]);
});

test("with an allowlist, a request that names no model still gets the operator's default", async () => {
  // The UI never names a model. The default is the operator's own setting
  // (OPENAI_MODEL here), so it is not checked against the list: an allowlist
  // that leaves it out must not turn every UI message into a 400.
  process.env.ALLOWED_MODELS = "gpt-4o-mini";
  process.env.OPENAI_MODEL = "operator-default";

  for (const payload of [{}, { model: "" }]) {
    const res = await chat(payload);
    await res.text();
    assert.equal(res.status, 200);
  }
  assert.deepEqual(requestedModels, ["operator-default", "operator-default"]);
});

test("a model id with characters outside the allowed set is refused before the provider is called", async () => {
  for (const model of ["x/../../v1/files?alt=sse#", "gpt 4o", "a".repeat(201)]) {
    const res = await chat({ model });
    assert.equal(res.status, 400, `expected 400 for ${JSON.stringify(model.slice(0, 40))}`);
    assert.equal(((await res.json()) as Record<string, string>).error, "Invalid request format");
  }
  assert.deepEqual(requestedModels, []);
});
