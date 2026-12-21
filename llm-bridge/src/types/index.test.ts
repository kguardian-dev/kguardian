import test from "node:test";
import assert from "node:assert/strict";
import { ChatRequestSchema, MessageSchema, LLMProvider } from "./index.js";

// Zod schema contract tests. The explicit max() and min() bounds in
// these schemas are the request-validation gate at the express
// boundary; a regression that loosens them either lets oversized
// payloads burn through provider TPM limits, or accepts malformed
// shapes that crash the downstream provider call.

test("MessageSchema accepts valid roles", () => {
  for (const role of ["user", "assistant", "system"]) {
    const out = MessageSchema.parse({ role, content: "hi" });
    assert.equal(out.role, role);
  }
});

test("MessageSchema rejects an unknown role", () => {
  // 'tool' is a real OpenAI role but NOT one of the three the bridge
  // accepts — guarding against future drift where someone adds 'tool'
  // to the provider but forgets to update the gate.
  assert.throws(() => MessageSchema.parse({ role: "tool", content: "x" }));
});

test("MessageSchema enforces content length cap (50_000)", () => {
  const ok = MessageSchema.parse({ role: "user", content: "a".repeat(50_000) });
  assert.equal(ok.content.length, 50_000);
  assert.throws(
    () => MessageSchema.parse({ role: "user", content: "a".repeat(50_001) }),
    "content >50_000 chars must be rejected to protect provider TPM",
  );
});

test("ChatRequestSchema rejects empty message", () => {
  // .min(1) — empty messages are degenerate and the downstream
  // provider would reject them anyway. Fail at the boundary.
  assert.throws(() => ChatRequestSchema.parse({ message: "" }));
});

test("ChatRequestSchema enforces 50_000-char message cap", () => {
  ChatRequestSchema.parse({ message: "a".repeat(50_000) });
  assert.throws(() => ChatRequestSchema.parse({ message: "a".repeat(50_001) }));
});

test("ChatRequestSchema enforces 2_000-char context cap", () => {
  ChatRequestSchema.parse({ message: "hi", context: "a".repeat(2_000) });
  assert.throws(
    () => ChatRequestSchema.parse({ message: "hi", context: "a".repeat(2_001) }),
    "context >2_000 chars must be rejected (LLM context budget)",
  );
});

test("ChatRequestSchema enforces 100-message history cap", () => {
  const make = (n: number) =>
    Array.from({ length: n }, () => ({ role: "user" as const, content: "hi" }));

  ChatRequestSchema.parse({ message: "x", history: make(100) });
  assert.throws(
    () => ChatRequestSchema.parse({ message: "x", history: make(101) }),
    "history >100 must be rejected (provider context window)",
  );
});

test("ChatRequestSchema accepts known LLMProvider values", () => {
  for (const p of [LLMProvider.OPENAI, LLMProvider.ANTHROPIC, LLMProvider.GEMINI, LLMProvider.COPILOT]) {
    const r = ChatRequestSchema.parse({ message: "hi", provider: p });
    assert.equal(r.provider, p);
  }
});

test("ChatRequestSchema rejects unknown provider strings", () => {
  // 'mistral' might be a valid LLM but isn't in our provider enum.
  assert.throws(() =>
    ChatRequestSchema.parse({ message: "hi", provider: "mistral" as any }),
  );
});

test("ChatRequestSchema: optional fields are truly optional", () => {
  // Bare-minimum payload — only `message` is required.
  const r = ChatRequestSchema.parse({ message: "hello" });
  assert.equal(r.message, "hello");
  assert.equal(r.provider, undefined);
  assert.equal(r.history, undefined);
});

test("ChatRequestSchema accepts the model ids providers and gateways use", () => {
  // One row per form in the wild. Every one of these is passed through on
  // main, so refusing any of them would break a caller that works today.
  for (const model of [
    // The three built-in defaults, and the plain vendor form.
    "gpt-4o",
    "claude-opus-4-8",
    "gemini-2.0-flash",
    "gpt-4.1",
    "o3-mini",
    // OpenAI fine-tunes: colons, and an empty field between two of them.
    "ft:gpt-4o-mini-2024-07-18:my-org:custom:abc123",
    "ft:gpt-4o-mini-2024-07-18:my-org::abc123",
    // Bedrock: dotted, a version after a colon, a region prefix, an ARN.
    "anthropic.claude-3-5-sonnet-20241022-v2:0",
    "us.anthropic.claude-3-5-sonnet-20241022-v2:0",
    "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.amazon.nova-pro-v1:0",
    // Vertex: a version after an @, and the publisher path.
    "text-bison@002",
    "publishers/google/models/gemini-2.0-flash",
    // Azure deployment names are the operator's own: letters, digits, - _ .
    "my-gpt4o_deployment.v2",
    "_staging-gpt-4o",
    // LiteLLM and OpenRouter: provider/model, with a variant tag.
    "openai/gpt-4o",
    "bedrock/amazon.nova-pro-v1:0",
    "my-team/llama-3.3-70b",
    "meta-llama/llama-3.1-8b-instruct:free",
    // Ollama: name:tag, and a registry path.
    "llama3.2:3b",
    "hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF:Q4_K_M",
    // Hugging Face org/model, as vLLM and TGI serve it.
    "meta-llama/Meta-Llama-3.1-8B-Instruct",
    "Qwen/Qwen2.5-72B-Instruct",
    // Cloudflare's OpenAI-compatible endpoint: a leading @.
    "@cf/meta/llama-3.1-8b-instruct",
    "@hf/thebloke/zephyr-7b-beta-awq",
    // A server started on a local path serves the path as the id.
    "/models/Meta-Llama-3.1-8B-Instruct",
    "./models/llama-3.gguf",
    "accounts/fireworks/models/llama-v3p1-70b-instruct",
    "a".repeat(200),
  ]) {
    assert.equal(ChatRequestSchema.parse({ message: "hi", model }).model, model);
  }
  // An empty model has always meant "use the provider's default".
  assert.equal(ChatRequestSchema.parse({ message: "hi", model: "" }).model, "");
});

test("ChatRequestSchema bounds the model id's length and characters", () => {
  // The id goes into the Gemini URL path as written, into the provider
  // request and into the bridge's reply, so it is bounded like its sibling
  // fields. Nothing that changes where a URL points gets through: no
  // whitespace or control characters, no ? # % \, and no ".." anywhere.
  for (const model of [
    "a".repeat(201),
    "gpt 4o",
    "gpt-4o\n",
    "gpt-4o\r\nX-Injected: 1",
    "gpt-4o\u0000",
    "gemini-2.0-flash?alt=sse",
    "gemini-2.0-flash#",
    "gemini%2F2.0",
    "%2e%2e/v1/files",
    "a\\b",
    "..",
    "../../v1/files",
    "x/../../v1/files",
    "x/..",
    "a..b",
    "mod\u00e8le",
    "{\"a\":1}",
    // Harmless in a path, and still refused: the rule lists the characters
    // model ids are known to use rather than the ones known to do damage.
    "user~model",
    "a=b",
    "a,b",
    "gpt-4o(prod)",
    "gpt-*",
    "gpt-4o!",
  ]) {
    assert.throws(
      () => ChatRequestSchema.parse({ message: "hi", model }),
      `model ${JSON.stringify(model.slice(0, 40))} must be rejected`,
    );
  }
  assert.throws(() => ChatRequestSchema.parse({ message: "hi", model: 42 as any }));
});
