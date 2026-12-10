# AI providers

A summary is in the [README](../README.md#ai-providers). This page has the detail.

## How the AI provider is configured

Set `AI_PROVIDER` in `backend/.env`:

- **`heuristic`** — deterministic, no key, works offline. It is a real provider:
  it produces valid queries (from the intent library), rule-based evaluations,
  and grounded pivots. This is what the test suite runs against, so the whole
  product loop is verified with no external dependency.
- **`openai`** — calls an OpenAI model (default `gpt-5.4`) through the official
  SDK's Responses API with **strict Structured Outputs**. Set `OPENAI_API_KEY`.
  `OPENAI_BASE_URL` points it at Azure/a gateway/an OpenAI-compatible host.
- **`anthropic`** — calls Claude (`claude-opus-4-8`) through the official SDK
  with `messages.parse` and validated Pydantic output. Set `ANTHROPIC_API_KEY`.
- **`ollama`** — any local or self-hosted model behind an OpenAI-compatible
  `/v1` endpoint (Ollama, LM Studio, vLLM, llama.cpp server). Set
  `OLLAMA_BASE_URL` and `OLLAMA_MODEL`. Pointed at localhost, nothing leaves
  the machine.

Both LLM providers fall back to the heuristic engine on any error (unless
`AI_FALLBACK_TO_HEURISTIC=false`), so the loop never breaks because of the LLM.
`/api/system/health` reports `ai.provider`, `ai.model` and `ai.live`, and the
UI badge shows the model — a provider that quietly fell back is visible, not
hidden behind its name.

**Why the OpenAI provider has its own "wire" schemas.** Strict Structured
Outputs rejects free-form objects and most JSON-Schema constraints, and
`QueryIntent.params` is a `dict`. So the model fills a flat, strict-safe schema
(`params` as name/value pairs) which is then converted and **re-validated**
against the shared app schemas. Anything that will not convert is dropped, never
repaired: an unknown `intent_key`, a parameter under a name the intent does not
declare, an invented `result_id`, or a query that violates a schema constraint.
An unusable time window is the one exception — it is replaced with a window
anchored on the analyst's own evidence rather than losing the query.

The intent catalog sent to the model is generated from the template library
(`services/templates.py: catalog_lines()`), including each intent's exact
parameter names, so the prompt cannot drift from what the adapter reads.
`test_advertised_catalog_params_all_translate` asserts that for every intent in the catalogue.

Both implement the same `AIProvider` interface and return the same validated
schemas, so the engine, API, and UI are identical either way. There are separate
methods for generate-queries and evaluate-results — no single mega-prompt. Every AI output is validated before use, and the AI can only propose
**intents from a fixed catalog** and **entities taken from real events** — it
never emits backend query syntax.

**What leaves the machine when an LLM provider is enabled.** Only
**normalized fields** — timestamp, user, host, IPs, process, command line,
entity IDs, hash, outcome, and the intent catalog. `raw_content` (the verbatim
source document) is never sent, and neither is the stored raw excerpt of a
query result; result evaluation sends the normalized summaries only, capped at
`AI_MAX_RESULTS_IN_CONTEXT` (default 50). With `AI_PROVIDER=heuristic`
**nothing leaves the machine at all**. `test_payload_never_contains_raw_content`
asserts the boundary.

**Trust boundaries are enforced in the data model**, not just
convention:

- `TimelineEvent.raw_content` is written once and never updated.
- `analyst_notes` and `ai_context` are separate columns; note endpoints write
  only the former, AI code paths write only the latter.
- Evaluations and pivots live in their own tables, clearly AI-authored.
