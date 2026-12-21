# kguardian Style Guide

This document defines naming, terminology, and tone conventions used in kguardian's documentation, READMEs, and any user-facing copy. Apply it when adding or revising content. Tier-2 docs cleanup (PR `tier2-structure`) introduced this file; future tiers reference it instead of relitigating these rules.

## Naming

### Product name

The product name is `kguardian` — lowercase, always. That includes the start of a sentence ("kguardian watches pod traffic …"), titles, frontmatter, and headings. Never `KGuardian`, `Kguardian`, `KGUARDIAN`, or `K-Guardian`.

Use `kguardian` (the package/system) when speaking about the project as a whole. Use a component noun (below) when you mean a specific binary or service.

### Component nouns

The system has seven named components. When referring to the specific kguardian component, capitalize as proper nouns:

- **Controller** — the eBPF DaemonSet that captures pod traffic and syscalls.
- **Broker** — the Rust + Actix-web service that stores observed behavior in PostgreSQL and serves it back over an HTTP API.
- **UI** — the React + TypeScript frontend that visualises pod-to-pod traffic.
- **CLI** — the `kubectl kguardian` plugin (the `advisor` source directory) that generates policies from the observed baseline.
- **Evaluator** — the Go service that checks live flows against `AuditNetworkPolicy` CRDs and reports would-deny verdicts.
- **LLM Bridge** — the TypeScript service that runs the assistant's tools in-process against the Broker, streams responses to the UI over SSE, and serves the optional MCP endpoint at `/mcp` for external MCP clients.
- **database** — the PostgreSQL instance behind the Broker (lowercase; it is off-the-shelf, not a kguardian binary).

There is no longer a separate MCP Server component. A standalone Go `mcp-server` existed until PR #1197 (2026-07-28) and was retired when its tool registry moved in-process into the LLM Bridge; that same registry is what the LLM Bridge now re-serves over HTTP. Write "the MCP endpoint" (a route on the LLM Bridge), never "the MCP Server". The same applies to `advisor serve` — the advisor's in-cluster HTTP mode was retired in that PR and the `advisor` directory now builds only the CLI.

When the same words appear generically (a controller in another tool, the broker pattern, a ui), keep them lowercase.

Avoid the awkward "kguardian Controller" form — within kguardian's own README and docs, "the Controller" is unambiguous. Reach for the qualified form ("kguardian's Controller") only when the surrounding text is comparing kguardian to other projects, where the bare proper noun could be mistaken for someone else's component.

### Binary and CLI

- The binary on disk is `kubectl-kguardian`. Use this exact spelling **only** when literally referring to the file (install instructions, `mv` targets, `which` output).
- The CLI is invoked as `kubectl kguardian <subcommand>` — no hyphen, space-separated, written in `code` font.
- Do not write `kguardian-cli`. It is not a binary, command, or package name and never has been.

### Generated artefact names

- Capitalise Kubernetes API kinds when referring to the resource: `NetworkPolicy`, `CiliumNetworkPolicy`, `CiliumClusterwideNetworkPolicy`, `SeccompProfile`.
- Use lowercase plain-English when speaking about the concept: "a network policy", "the seccomp profile JSON", "a Cilium policy".

## Tone

- **Specific over fluff.** Prefer concrete numbers, kernel versions, and command examples. A docs sentence with a kernel version, a Helm version, and a kubectl flag in it is almost always stronger than one without.
- **No tool count.** The assistant's tool set changes, and a number in prose is wrong from the next addition on. Write "the assistant's tools" and point at `llm-bridge/src/tools/registry.ts`, or at `tools/list` on the MCP endpoint, for the current set.
- **Emoji in headings: root README only.** The root `README.md` uses emoji+badge headings — a deliberate choice from the 2026-07 redesign. Docs-site pages (`docs/*.mdx`) and component READMEs stay emoji-free in headings. Emoji is fine everywhere in feature-comparison tables, badges, and inline status markers (`✅`, `❌`, `🔜`).
- **Banned marketing words.** The following do not appear in user-facing copy:
  - "made simple"
  - "tailored"
  - "zero-trust" (we mean default-deny — say that)
  - "powerful"
  - "next-generation", "cutting-edge", "world-class"
  - "say goodbye to …"
  - "hello to …"
- **No unqualified "real-time".** kguardian's UI polls the Broker (~5 second cadence). When describing this, write "live view (polled, ~5s)" or simply "polled". Reserve "real-time" for sub-second push paths kguardian does not currently have.

## Versioning and links

- Pin nothing in copy-paste install snippets — install unpinned so snippets never drift behind newer releases. Only show a pinned version when the snippet is specifically demonstrating version pinning.
- Internal docs links are repo-relative (`/installation`, `/quickstart`, `/architecture`). External links use full URLs.
- Cross-link rather than duplicate. If the same install snippet, comparison table, or "what is kguardian?" pitch already lives somewhere canonical, link to it instead of copy-pasting.

## Canonical sources for repeated content

When the same content would otherwise appear in multiple places, this is the canonical home and everything else links to it:

| Topic | Canonical source |
|---|---|
| "What is kguardian?" pitch | `README.md` lede — used verbatim in `docs/index.mdx` and `docs/concepts/overview.mdx` |
| Feature comparison table | `docs/index.mdx` `## Comparison with Other Tools` |
| Install snippets (Helm, Krew, manual, Kind, custom values) | `docs/installation.mdx` |
| Quickstart-flow install (one Helm command + link) | `docs/quickstart.mdx` Step 1 |
| Generated policy examples | `docs/policy-gallery/` |
| Enabling the AI assistant + provider/gateway values | `docs/installation.mdx` `### AI Assistant` |
| Connecting an external MCP client to the endpoint | `docs/guides/mcp-endpoint.mdx` |
| LLM Bridge env vars, routes, and local development | `llm-bridge/README.md` |

If a future change makes one of those locations no longer canonical, update this table in the same PR.
