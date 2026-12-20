import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";

// The Gemini path is the one place a caller's model id becomes part of a URL:
// /v1beta/models/<model>:generateContent, written as given. These tests go
// through the real route, because what stops a model id from pointing the
// request somewhere else is the request schema in front of the provider.

const { app } = await import("./index.js");

// Stand-in for the Gemini API (or a gateway behind GEMINI_BASE_URL). Records
// the path of every request it is sent, API key and all.
let gemini: http.Server;
let geminiPaths: string[] = [];
let appServer: http.Server;
let appURL = "";

before(async () => {
  gemini = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      geminiPaths.push(req.url ?? "");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ candidates: [{ content: { parts: [{ text: "hello" }] } }] }));
    });
  });
  await new Promise<void>((resolve) => gemini.listen(0, "127.0.0.1", resolve));

  process.env.GOOGLE_API_KEY = "test-key";
  process.env.GEMINI_BASE_URL = `http://127.0.0.1:${(gemini.address() as AddressInfo).port}/gemini`;
  delete process.env.GEMINI_MODEL;
  delete process.env.ALLOWED_MODELS;
  delete process.env.OPENAI_API_KEY;
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.GITHUB_TOKEN;

  appServer = http.createServer(app);
  await new Promise<void>((resolve) => appServer.listen(0, "127.0.0.1", resolve));
  appURL = `http://127.0.0.1:${(appServer.address() as AddressInfo).port}`;
});

after(async () => {
  await new Promise<void>((resolve) => appServer.close(() => resolve()));
  await new Promise<void>((resolve) => gemini.close(() => resolve()));
});

beforeEach(() => {
  geminiPaths = [];
});

function chat(model: string): Promise<Response> {
  return fetch(`${appURL}/api/chat/stream`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message: "hi", provider: "gemini", model }),
  });
}

test("a model id cannot move the Gemini request to another path", async () => {
  // Each of these used to be written into the URL as given. The first sent
  // the request, with the operator's API key, to /v1beta/v1/files; the second
  // swapped the method and added a query; the third cut the path short.
  for (const model of [
    "x/../../v1/files?alt=sse#",
    "gemini-2.0-flash:streamGenerateContent?key=1&x=",
    "gemini-2.0-flash#",
    "../tunedModels/other",
    "%2e%2e/%2e%2e/v1/files",
    "x\\..\\..\\v1\\files",
  ]) {
    const res = await chat(model);
    assert.equal(res.status, 400, `expected 400 for ${JSON.stringify(model)}`);
    assert.equal(((await res.json()) as Record<string, string>).error, "Invalid request format");
  }
  assert.deepEqual(geminiPaths, [], "a refused model must not reach the provider");
});

test("a model id the schema accepts is sent to Gemini as written", async () => {
  // No percent-encoding: the bytes on the wire are what they were before the
  // schema bounded the id, for every id it lets through.
  for (const model of ["gemini-2.0-flash", "team-a/gemini-2.0-flash@v1:tuned", "@cf/google/gemma-7b-it"]) {
    const res = await chat(model);
    await res.text();
    assert.equal(res.status, 200, `expected 200 for ${model}`);
  }
  assert.deepEqual(geminiPaths, [
    "/gemini/v1beta/models/gemini-2.0-flash:generateContent",
    "/gemini/v1beta/models/team-a/gemini-2.0-flash@v1:tuned:generateContent",
    "/gemini/v1beta/models/@cf/google/gemma-7b-it:generateContent",
  ]);
});
