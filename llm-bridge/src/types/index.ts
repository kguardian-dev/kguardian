import { z } from "zod";

// LLM Provider types
export enum LLMProvider {
  OPENAI = "openai",
  ANTHROPIC = "anthropic",
  GEMINI = "gemini",
  COPILOT = "copilot",
}

// Message history
export const MessageSchema = z.object({
  role: z.enum(['user', 'assistant', 'system']),
  content: z.string().max(50000),
});

export type Message = z.infer<typeof MessageSchema>;

// A model id as providers and gateways write them: letters, digits and
// . _ : / @ + - ("gpt-4o", "my-team/llama-3.3-70b", "amazon.nova-pro-v1:0",
// "text-bison@002", "@cf/meta/llama-3.1-8b-instruct", "/models/llama-3").
// Any of those characters may come first: Cloudflare's ids start with "@",
// and a server started on a local path serves the path as the id.
//
// The caller picks the id, and the Gemini path writes it into the request
// URL as given: /v1beta/models/<model>:generateContent. So nothing that
// changes where a URL points is accepted: no whitespace or control
// characters, no ? # % \, and no ".." (below). What is left can only name
// something under /models/. Empty stays valid, because it has always meant
// "use the provider's default".
const MODEL_ID = /^[A-Za-z0-9._:/@+-]*$/;

const ModelSchema = z
  .string()
  .max(200, "model must be at most 200 characters")
  .regex(MODEL_ID, "model may contain only letters, digits and . _ : / @ + -")
  // "x/../y" is all allowed characters, and a path to somewhere else.
  .refine((model) => !model.includes(".."), "model must not contain '..'");

// Request/Response schemas
export const ChatRequestSchema = z.object({
  message: z.string().min(1).max(50000),
  provider: z.nativeEnum(LLMProvider).optional(),
  model: ModelSchema.optional(),
  context: z.string().max(2000).optional(),
  history: z.array(MessageSchema).max(100).optional(),
});

export type ChatRequest = z.infer<typeof ChatRequestSchema>;

export interface ChatResponse {
  message: string;
  provider: LLMProvider;
  model: string;
}

export interface ErrorResponse {
  error: string;
  details?: string;
}

// Broker API tool definitions
export interface ToolCall {
  name: string;
  arguments: Record<string, any>;
}

export interface ToolResult {
  data: any;
  error?: string;
}
