import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import express, { Request, RequestHandler, Response } from "express";
import cors from "cors";
import rateLimit from "express-rate-limit";
import dotenv from "dotenv";
import { ZodError } from "zod";
import { ChatRequestSchema, LLMProvider, type ErrorResponse } from "./types/index.js";
import { McpClient } from "./mcpClient.js";
import { log } from "./logger.js";
import { streamOpenAI, streamCopilot } from "./providers/openai.js";
import { streamAnthropic, type StreamEvent } from "./providers/anthropic.js";
import { callGemini } from "./providers/gemini.js";
import { requireBearer } from "./mcp/auth.js";
import { MCP_PATH, mcpConfigFromEnv } from "./mcp/config.js";
import { createMcpRouter } from "./mcp/router.js";
import type { ChatRequest } from "./types/index.js";

// Load environment variables
dotenv.config();

// Exported for integration tests (the main-module guard prevents the server
// from auto-starting on import).
export const app = express();
// Trim env reads so a pasted "8080\n" or "  8080" doesn't propagate
// downstream. Node's listen() is lenient about whitespace via
// parseInt, but `cors({ origin })` compares the env value to the
// request Origin header verbatim — a whitespace-padded env value
// silently breaks the CORS check (no header ever matches " https://
// example.com "). Same defensive-trim pattern from the controller /
// evaluator / mcp-server env reads.
const port = (process.env.PORT?.trim() || "8080");
const mcpConfig = mcpConfigFromEnv(process.env);

/**
 * What a chat token may be: printable ASCII with no spaces, at most 1024
 * characters. That is what every HTTP client can put in an Authorization
 * header and every server reads back unchanged, and short enough to leave
 * room for the rest of a request's headers: with a 20 kB token both ends
 * start and every request is then refused with a 431. The UI's proxy applies
 * the same rule (frontend vite.config.ts), so the two ends accept and refuse
 * the same values.
 */
const BEARER_TOKEN = /^[\x21-\x7e]{1,1024}$/;

export interface ChatAuth {
  /** Shared secret required as `Authorization: Bearer <token>`, or null for no auth. */
  token: string | null;
  /** Why the bridge must not run with these settings, or null. Never contains the token. */
  error: string | null;
}

/**
 * Chat route auth from the environment.
 *
 * CHAT_AUTH_TOKEN is the shared secret /api/chat/stream requires as
 * `Authorization: Bearer <token>`. The route spends the provider API key and
 * hands the caller cluster telemetry through the tools, and without a token
 * anything that can reach the Service can use it. The UI is not such a
 * caller: its server proxies /llm-api and adds the header itself, so the
 * token never reaches a browser. It is a separate secret from MCP_AUTH_TOKEN,
 * which covers /mcp only and is handed to external clients.
 *
 * Unset or whitespace-only, the route takes no token, as it did before the
 * variable existed: the same rule as MCP_AUTH_TOKEN (mcp/config.ts).
 *
 * CHAT_AUTH_REQUIRED (true or 1) is for whoever wires the token from a
 * Secret and cannot see its value, the chart for one. With it set, "no
 * token" is an error instead of an open route: an empty Secret value would
 * otherwise start a bridge that serves the route to everyone while the
 * operator believes they closed it. That is stricter than MCP_AUTH_TOKEN and
 * the Broker's tokens, which deliberately read empty as unset.
 *
 * A token that is set but cannot travel in a header (see BEARER_TOKEN) is an
 * error either way. No client could present it, and the UI's proxy could not
 * send it.
 *
 * Pure, so it is unit-testable; the caller decides what to do with `error`.
 */
export function chatAuthFromEnv(env: Record<string, string | undefined>): ChatAuth {
  const token = env.CHAT_AUTH_TOKEN?.trim() || null;
  const flag = env.CHAT_AUTH_REQUIRED?.trim().toLowerCase();
  const required = flag === "true" || flag === "1";

  if (token === null) {
    const error = required
      ? "CHAT_AUTH_REQUIRED is set but CHAT_AUTH_TOKEN is empty, so the chat route would take no token. " +
        "Put a token in CHAT_AUTH_TOKEN (check the value of the Secret it is read from), " +
        "or unset CHAT_AUTH_REQUIRED to serve the route without one."
      : null;
    return { token: null, error };
  }
  if (!BEARER_TOKEN.test(token)) {
    return {
      token: null,
      error:
        "CHAT_AUTH_TOKEN is not usable as a bearer token: it must be printable ASCII with no spaces, " +
        "at most 1024 characters, and the value set is not, so no client could send it. " +
        "Generate one with: openssl rand -hex 32",
    };
  }
  return { token, error: null };
}

const chatAuth = chatAuthFromEnv(process.env);
// Logged here rather than in startServer, so the reason is in the log however
// the app comes to be served: the 503 the chat route then answers points there.
if (chatAuth.error) log.error(chatAuth.error);

/**
 * Browser origins on this machine: http(s) on localhost, 127.0.0.1 or [::1],
 * any port. That covers the Vite dev server calling the bridge directly and a
 * browser-based MCP client (the MCP Inspector, say) reaching a port-forwarded
 * bridge.
 */
export const LOOPBACK_ORIGIN = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/;

/**
 * The CORS `origin` option. ALLOWED_ORIGIN, when set, is used verbatim (an
 * explicit `*` is still honoured). Unset, only loopback origins are allowed.
 *
 * The deployed UI never needs CORS: the browser calls its own origin
 * (/llm-api) and vite proxies that to the bridge server-side. The old `*`
 * default instead let any web page a user had open drive a port-forwarded
 * bridge — spend the provider key on /api/chat and read back cluster
 * telemetry from the tools or /mcp. Pure, so it is unit-testable.
 */
export function corsOriginFromEnv(value: string | undefined): string | RegExp {
  return value?.trim() || LOOPBACK_ORIGIN;
}

// Middleware. `cors()` is deliberately first: with the default
// `allowedHeaders` unset it reflects the browser's
// Access-Control-Request-Headers back, which is what lets a browser-based
// MCP client send `mcp-protocol-version` (and `authorization`) without the
// preflight being rejected. Only allowed origins get CORS headers, so a
// browser MCP client on another origin needs ALLOWED_ORIGIN set to it; the
// endpoint is intended for non-browser clients reached over port-forward,
// which CORS does not affect.
app.use(cors({ origin: corsOriginFromEnv(process.env.ALLOWED_ORIGIN) }));

// Rate limiting for chat endpoint
const chatLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  message: { error: 'Too many requests' },
});

// Where the chat route's limiter sits depends on whether the route has auth
// settings, so that a bridge with none behaves exactly as it did before the
// token existed.
//
// With none (no CHAT_AUTH_TOKEN, no CHAT_AUTH_REQUIRED): body parser, then
// the limiter, then the handler, as always. A body the parser refuses is
// answered 400 or 413 without reaching the limiter and does not count
// against it.
//
// With a token: the limiter, then the bearer check, both registered here
// ahead of the body parser, then the parser, then the handler further down.
// Behind the parser, a caller without the token was answered by the parser
// first, with a 400 for malformed JSON or a 413 for an oversized body. The
// limiter stays in front of the check, as on /mcp, so guesses at the token
// are rate-limited too.
//
// With settings the bridge must not run with (see chatAuthFromEnv),
// startServer exits before listening. The route is wired as with a token and
// refuses every request, so an app served some other way is closed rather
// than open; the reason is in the log, not in the answer to an
// unauthenticated caller.
const chatGuarded = chatAuth.token !== null || chatAuth.error !== null;
if (chatGuarded) {
  const chatGuard: RequestHandler = chatAuth.error
    ? (_req, res) => {
        res.status(503).json({ error: "Chat is unavailable", details: "See the llm-bridge log" });
      }
    : requireBearer(chatAuth.token, "kguardian-chat");
  app.post("/api/chat/stream", chatLimiter, chatGuard);
}

app.use(express.json({ limit: '100kb' }));

// Initialize the in-process assistant. Note: the class is named "McpClient"
// for historical reasons; it no longer talks to a separate MCP server —
// all tools execute in-process (src/tools/*), reaching the broker
// directly. No constructor arg needed.
const mcpClient = new McpClient();

/**
 * Compute available providers from a key-value env map. Pure — takes
 * the env in as a parameter so it's unit-testable without touching
 * process.env. The exported `availableProvidersFromEnv` form lets
 * tests pass arbitrary maps; the internal `getAvailableProviders`
 * binds it to the live process env.
 *
 * Whitespace-only values count as MISSING. The native `if (env.X)`
 * check treated `"  "` as truthy, so an operator setting
 * ANTHROPIC_API_KEY="  " to "disable" the provider got /health
 * reporting it as available, requests routing to it, and then a
 * 401 from the Anthropic API at runtime. Trimming pre-check makes
 * the disable-by-whitespace pattern Just Work.
 */
export function availableProvidersFromEnv(
  env: Record<string, string | undefined>,
): LLMProvider[] {
  const providers: LLMProvider[] = [];
  if (env.OPENAI_API_KEY?.trim()) providers.push(LLMProvider.OPENAI);
  if (env.ANTHROPIC_API_KEY?.trim()) providers.push(LLMProvider.ANTHROPIC);
  if (env.GOOGLE_API_KEY?.trim()) providers.push(LLMProvider.GEMINI);
  if (env.GITHUB_TOKEN?.trim()) providers.push(LLMProvider.COPILOT);
  return providers;
}

function getAvailableProviders(): LLMProvider[] {
  return availableProvidersFromEnv(process.env);
}

/**
 * The model ids a chat request may name, from ALLOWED_MODELS (comma-separated,
 * matched exactly and case-sensitively), or null when it is unset or blank
 * and every id the request schema accepts is passed through to the provider.
 * (The schema refuses some ids whatever this is set to: see ModelSchema.)
 *
 * The caller picks the model and the bridge sends it with the operator's API
 * key, so without a list a caller can move every request to the most
 * expensive model the key, or the gateway behind it, will serve.
 *
 * Only a model the request names is checked. A request that names none (the
 * UI never does) gets the provider's default, which is the operator's own
 * setting (OPENAI_MODEL and friends), so leaving the default off the list
 * does not break the UI. Pure, so it is unit-testable.
 */
export function allowedModelsFromEnv(env: Record<string, string | undefined>): Set<string> | null {
  const models = (env.ALLOWED_MODELS ?? "")
    .split(",")
    .map((model) => model.trim())
    .filter(Boolean);
  return models.length > 0 ? new Set(models) : null;
}

// Provider resolution shared by the JSON and SSE chat routes. Returns either
// the resolved provider or a ready-to-send error (status + body) so both
// routes apply identical "no provider" / "provider not configured" handling.
type ProviderResolution =
  | { ok: true; provider: LLMProvider }
  | { ok: false; status: number; body: ErrorResponse };

function resolveProvider(chatRequest: ChatRequest): ProviderResolution {
  const availableProviders = getAvailableProviders();
  if (availableProviders.length === 0) {
    return {
      ok: false,
      status: 503,
      body: {
        error: "No LLM provider configured",
        details:
          "Please configure at least one API key: OPENAI_API_KEY, ANTHROPIC_API_KEY, GOOGLE_API_KEY, or GITHUB_TOKEN",
      },
    };
  }
  const provider = chatRequest.provider || availableProviders[0];
  if (!availableProviders.includes(provider)) {
    return {
      ok: false,
      status: 400,
      body: {
        error: `Provider ${provider} not configured`,
        details: `Available providers: ${availableProviders.join(", ")}`,
      },
    };
  }
  return { ok: true, provider };
}

// Health check endpoint. `status` and `hasProvider` are load-bearing — the
// chart's liveness/readiness probes and the frontend's provider gate read
// them — so `mcp` is added alongside rather than reshaping the body.
app.get("/health", (req: Request, res: Response) => {
  const availableProviders = getAvailableProviders();
  res.json({
    status: "healthy",
    hasProvider: availableProviders.length > 0,
    mcp: mcpConfig.enabled,
  });
});

// External MCP endpoint. Mounted only when enabled, so /mcp 404s on a default
// install exactly as if the route did not exist — no "deployed but off"
// endpoint answering with a 403 and inviting probing. Placed after the JSON
// body parser (the transport is handed the already-parsed body) and before
// the chat routes, though it carries its own rate limiter and auth so the
// ordering is not load-bearing.
if (mcpConfig.enabled) {
  app.use(MCP_PATH, createMcpRouter(mcpConfig));
}

// Streaming chat endpoint (Server-Sent Events). Emits incremental `text`,
// summarized `thinking`, and `tool_use`/`tool_result` activity events, then a
// terminal `done` (or `error`). Anthropic, OpenAI and Copilot stream natively;
// Gemini runs non-streaming and arrives as a single `text` chunk after its
// tool activity, so the frontend uses one stream transport for every provider.
//
// The limiter runs here, behind the body parser, unless the route has auth
// settings: then it already ran ahead of the parser (see chatGuarded above).
const chatRouteLimiter: RequestHandler = chatGuarded ? (_req, _res, next) => next() : chatLimiter;
app.post("/api/chat/stream", chatRouteLimiter, async (req: Request, res: Response) => {
  let chatRequest: ChatRequest;
  let provider: LLMProvider;

  // Pre-stream validation + provider resolution still use JSON errors, since
  // the SSE headers have not been written yet.
  try {
    chatRequest = ChatRequestSchema.parse(req.body);
    const allowedModels = allowedModelsFromEnv(process.env);
    if (allowedModels && chatRequest.model && !allowedModels.has(chatRequest.model)) {
      // Names the refused model (the schema bounds its length and characters)
      // and not the list, which is the operator's configuration.
      return res.status(400).json({
        error: "Model not allowed",
        details: `Model "${chatRequest.model}" is not in ALLOWED_MODELS; omit model to use the default`,
      } as ErrorResponse);
    }
    const resolution = resolveProvider(chatRequest);
    if (!resolution.ok) {
      return res.status(resolution.status).json(resolution.body);
    }
    provider = resolution.provider;
  } catch (error) {
    if (error instanceof ZodError) {
      return res.status(400).json({
        error: "Invalid request format",
        details: error.issues.map((e: any) => e.message).join(", "),
      } as ErrorResponse);
    }
    log.error("Error validating stream request:", error);
    return res.status(500).json({ error: "An unexpected error occurred" } as ErrorResponse);
  }

  // Open the SSE stream.
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    // Disable proxy buffering (nginx) so events flush to the client live.
    "X-Accel-Buffering": "no",
  });

  const emit = (event: StreamEvent): void => {
    res.write(`event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
  };

  // Abort the in-flight model stream if the client disconnects.
  const abort = new AbortController();
  res.on("close", () => abort.abort());

  // SSE keepalive. During a tool round no events flow for the whole MCP
  // round-trip; an idle intermediary (nginx ingress default proxy-read-timeout
  // is 60s) would close the connection and break the stream. A periodic comment
  // ping keeps it alive — comments (lines starting ":") are ignored by the
  // EventSource client and don't affect the event data.
  const heartbeat = setInterval(() => {
    if (!res.writableEnded) res.write(": ping\n\n");
  }, 15000);

  log.debug(`Processing streaming chat request with provider: ${provider}`);

  try {
    switch (provider) {
      case LLMProvider.ANTHROPIC:
        await streamAnthropic(chatRequest, mcpClient, emit, abort.signal);
        break;
      case LLMProvider.OPENAI:
        await streamOpenAI(chatRequest, mcpClient, emit, abort.signal);
        break;
      case LLMProvider.COPILOT:
        await streamCopilot(chatRequest, mcpClient, emit, abort.signal);
        break;
      case LLMProvider.GEMINI: {
        // No native streaming path yet: tool activity is emitted as it
        // happens and the answer arrives as one text chunk.
        const response = await callGemini(chatRequest, mcpClient, emit);
        emit({ type: "text", delta: response.message });
        emit({ type: "done", model: response.model });
        break;
      }
    }
  } catch (error) {
    // Map upstream rate-limit / overload to a clear, actionable message rather
    // than leaking a raw SDK string. A client disconnect does NOT reach here —
    // the streaming providers return cleanly on abort.
    const status = (error as { status?: number })?.status;
    const detail =
      status === 429
        ? "The AI provider is rate-limiting requests right now. Please retry in a few seconds."
        : status === 529 || status === 503
          ? "The AI provider is temporarily overloaded. Please retry in a few seconds."
          : error instanceof Error
            ? error.message
            : "An internal error occurred";
    log.error("Streaming chat error:", detail);
    // Headers are already sent, so surface the failure over SSE rather than
    // as an HTTP status. Guard the write in case the client already closed.
    if (!res.writableEnded) {
      emit({ type: "error", error: detail });
    }
  } finally {
    clearInterval(heartbeat);
    res.end();
  }
});

// Start server — but only when this module is the process entrypoint.
// Unit tests import `availableProvidersFromEnv` from this file; if the
// server (and its open socket handle) started on import, the test
// process would never exit and `npm test` would hang. The main-module
// guard keeps `node dist/index.js` / `tsx src/index.ts` behaviour
// identical while making the module import-safe.
function startServer() {
  // Refuse to start on chat auth settings that would leave the route open
  // against the operator's stated intent, or unusable (see chatAuthFromEnv).
  // A pod that fails to start is seen; an open route is not. The reason was
  // logged when the module loaded.
  if (chatAuth.error) process.exit(1);

  const server = app.listen(port, () => {
    const availableProviders = getAvailableProviders();
    log.info(`LLM Bridge listening on port ${port}`);
    log.info(`Broker URL: ${process.env.BROKER_URL || "(default)"}`);
    log.info(`Available providers: ${availableProviders.join(", ") || "NONE"}`);
    const allowedModels = allowedModelsFromEnv(process.env);
    log.info(
      allowedModels
        ? `Models a request may name: ${[...allowedModels].join(", ")}`
        : "Models a request may name: any (set ALLOWED_MODELS to restrict them)",
    );
    // State the MCP posture explicitly at startup. "Is it on, and does it
    // want a token?" is the first thing an operator debugging a client
    // connection needs, and inferring it from the absence of a log line is
    // exactly the "silently deployed-but-off" failure this project has been
    // burned by before.
    if (mcpConfig.enabled) {
      log.info(
        `MCP endpoint: enabled at ${MCP_PATH} ` +
        `(auth: ${mcpConfig.authToken ? "bearer token required" : "none"}, ` +
        `rate limit: ${mcpConfig.rateLimitPerMin}/min)`,
      );
    } else {
      log.info("MCP endpoint: disabled (set MCP_ENABLED=true to serve tools at /mcp)");
    }
    // The same for the chat route, which is always served.
    log.info(
      chatAuth.token
        ? "Chat endpoint: /api/chat/stream (auth: bearer token required)"
        : "Chat endpoint: /api/chat/stream (auth: none; set CHAT_AUTH_TOKEN to require a bearer token)",
    );

    if (availableProviders.length === 0) {
      log.warn("WARNING: No LLM provider API keys configured!");
      log.warn("Set at least one: OPENAI_API_KEY, ANTHROPIC_API_KEY, GOOGLE_API_KEY, or GITHUB_TOKEN");
    }
  });

  // Graceful shutdown
  const shutdown = () => {
    server.close();
    process.exit(0);
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

const isMain = process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url) === resolve(process.argv[1]);
if (isMain) {
  startServer();
}
