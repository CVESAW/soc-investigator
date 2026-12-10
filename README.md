# Cursor for SOC

We're at the stage now where, if all the available evidence sat behind an API
or in a pile of CSVs, you could probably just set Claude Code loose on an
investigation and watch it gather most of the evidence.

The problem is that investigations need a human in the loop, and need to keep
one there:

- **Humans still have an intuitive edge.** Sometimes something just looks wrong
  before you can say why.
- **Humans can check things a tool can't**, like the specific context of an
  organisation or its network.
- **It's the kind of important task where a human should be in the loop.**

So while I was playing around with using Claude Code to review investigative
data, I built this tool instead, so that the human stays in the loop. You work
from a curated timeline of events. The AI proposes queries and pivots, and you
decide which ones run and what counts as evidence.

That philosophy is enforced by the architecture, not just the UI:

> **AI suggests. Analyst decides.**

> [!WARNING]
> **Localhost, single-user tool — no authentication.** The backend holds your
> SIEM/EDR credentials and will send requests to any connector URL you
> configure. Run it only on your own machine; never expose it to a network or
> the internet.

Generate, Execute, and Evaluate are three separate, explicit actions. Query
results never enter the timeline on their own. Raw evidence is never modified.
AI-inferred content is stored in different columns from analyst-authored content
and source-derived content, so the three can never be confused.

**A note on the investigative angles.** The AI doesn't write queries freehand.
It picks from a catalogue of investigative angles (called *intents* in the
code), such as "other PowerShell activity by this user" or "logons from this
source IP". There are 35 of them today, and I wrote them more or less off the
top of my head. When commercial versions of this kind of tool come out, built
by other people, expect far more extensive catalogues. If there's an angle you
always check and it's missing, it's one template to add: see
[`docs/INTENT_ROADMAP.md`](docs/INTENT_ROADMAP.md).

---

## See it in action

![Timeline built from one pasted PowerShell event](docs/screenshots/walkthrough/12-timeline-grown.png)

**[Walkthrough: from one suspicious PowerShell event to a 44-event timeline](docs/WALKTHROUGH.md)**
follows a real investigation on the bundled APT29 dataset, with screenshots of
every step: finding a starting event in Kibana, pasting the raw JSON, running
the suggested queries, having the AI review results line by line, and pivoting
again on what it finds.

---

## Example data

The repo comes with a loader for a public test dataset, so you can try the tool
without pointing it at anything real:

- **What it is:** day 1 of the MITRE ATT&CK Evaluations **APT29** emulation,
  196,081 Windows events, plus 1,347 synthetic baseline events. It was captured
  and published by the Open Threat Research Forge (OTRF)
  [Security-Datasets](https://github.com/OTRF/Security-Datasets) project
  (formerly Mordor).
- **It is test data.** The attack was run against a purpose-built lab range.
  There is no real organisation, no real personal data and no production
  telemetry in it; the account names (`pbeesly`, `dschrute`) are fictional. It
  is MIT licensed, so you can do what you like with it.
- **Where it lives:** the data itself isn't stored in this repo. The loader
  downloads the 13 MB archive straight from OTRF, verifies its SHA-256, and
  indexes it into your local Elasticsearch (see
  [How to start the application](#how-to-start-the-application)). The download
  is kept in `infrastructure/elastic/data/`.

Full provenance, licence and field reference:
[`infrastructure/elastic/DATASET.md`](infrastructure/elastic/DATASET.md).

---

## The investigation loop

```
  Paste raw event ─▶ Normalize ─▶ TIMELINE (curated evidence)
                                      │
                    Generate Queries  (New Events | All Events)
                                      │
                              Review query  ◀── read-only, not editable
                                      │
                              Execute Query  ◀── you click, one query
                                      │
                            Results panel  ◀── paginated, virtualized, separate
                                      │
                            Evaluate Results ◀── separate explicit AI step
                                      │
              ┌───────────────────────┼────────────────────────┐
        Key findings          Recommended evidence        Suggested pivots
              │                        │                        │
              │                Select ─▶ add to TIMELINE   Click a pivot
              │                  (raw + provenance)             │
              └──────────────────────────────────────▶  New suggested query
                                                          (NOT executed)
```

Every edge of that graph is recorded as **provenance** (Part 9): you can always
answer "why was this query generated?", "which result produced this timeline
event?", and "why was it considered relevant?".

---

## Architecture

```
┌─────────────┐   HTTP/JSON    ┌──────────────────────────────┐
│   React     │ ─────────────▶ │        FastAPI backend       │
│  frontend   │   (same-origin │                              │
│ (timeline,  │    /api only)  │  Investigation Engine        │  ← SIEM-agnostic core
│  queries,   │ ◀───────────── │    ├─ normalizer             │
│  details)   │                │    ├─ intent templates       │  ← playbook seed
└─────────────┘                │    ├─ coverage tracking      │
                               │    ├─ provenance graph       │
      NEVER touches ES         │    │                         │
                               │    ├─ AIProvider ────────────┼─▶ heuristic (offline default)
                               │    │                         │   or OpenAI / Claude / local model
                               │    └─ QueryAdapter ──────────┼─▶ Elastic adapter ─▶ Elasticsearch
                               │        (interface)           │   (+ Splunk, Wazuh, CrowdStrike,
                               └──────────────────────────────┘    SentinelOne — untested)
```

Two abstraction seams keep the moat (the engine) independent of vendors:

- **`AIProvider`** — the engine calls `generate_queries` / `evaluate_results`;
  it never imports an LLM SDK. Ships with a deterministic heuristic provider
  (no key, works offline, fully tested end-to-end) plus OpenAI and Claude
  providers with validated structured output.
- **`QueryAdapter`** — the engine emits logical **intents** ("find PowerShell by
  user X within ±24h"); adapters translate to backend syntax. Only the Elastic
  adapter knows Query DSL. Adding Splunk is one new class.

---

## Directory structure

```
soc_tool/
├── infrastructure/elastic/     # the local SIEM (set up separately) — see its README
│   ├── docker-compose.yml       Elasticsearch 9.4.4 + Kibana
│   ├── scripts/, queries/       loader, ECS transform, 22-query pack
│   └── DATASET.md, API.md        197k-event APT29 + synthetic corpus
│
├── backend/                    # FastAPI service (this is the product backend)
│   ├── app/
│   │   ├── models.py            SQLAlchemy domain model (Part 14)
│   │   ├── schemas/             canonical event, intents, AI contracts
│   │   ├── services/
│   │   │   ├── normalizer.py    raw event → canonical schema
│   │   │   ├── templates.py     investigative intent library
│   │   │   ├── engine.py        timeline, events, promotion, coverage
│   │   │   ├── query_engine.py  generate → execute → evaluate → pivot
│   │   │   ├── provenance.py    provenance edges
│   │   │   ├── adapters/        QueryAdapter interface + Elastic
│   │   │   └── ai/              AIProvider interface + heuristic + OpenAI + Claude
│   │   └── routers/             HTTP API
│   ├── tests/                   87 tests incl. e2e Scenario A & B
│   └── README.md
│
└── frontend/                   # React + TypeScript workspace
    └── src/
        ├── api/                 typed client (talks only to /api)
        └── components/          Timeline · InvestigationPanel · EventDetails
```

---

## Technology choices (Part 20) and rationale

| Layer | Choice | Why |
|---|---|---|
| Backend | **Python / FastAPI** | Reuses the Elastic env's ECS normalizer; Pydantic gives validated AI output for free; SQLAlchemy models provenance as typed entities. Full rationale in `backend/README.md`. |
| Database | **SQLite** (SQLAlchemy) | Local-first, zero-config, first-class entities. No Postgres until there's a concrete reason (Part 20). |
| AI | **OpenAI** (Responses API, strict Structured Outputs) or **Anthropic Claude** (`messages.parse`) | Validated structured output against Pydantic schemas. Behind the `AIProvider` seam so a local/customer-hosted model can replace either (Part 19). A deterministic heuristic provider works with no key at all. |
| SIEM | **Elasticsearch** via an adapter | First data source; the engine is vendor-neutral (Part 12). |
| Frontend | **React + TypeScript + Vite** | Standard, fast on a laptop. |
| Layout | **react-resizable-panels** | The three-pane resizable/collapsible workspace (Part 5). |
| Virtualization | **@tanstack/react-virtual** | Timeline and result lists render only visible rows — handles large sets without thousands of DOM nodes (Part 18). |

The UI deliberately uses a hand-built operational design system rather than a
generic component kit, per Part 21 ("professional SOC/DFIR tool… not a generic
chatbot"). It is a dense, dark, forensic-timeline layout — not a chat window.

---

## How to start the application

### 1. Start the SIEM (once)

```bash
cd infrastructure/elastic
cp .env.example .env            # fill in the 4 secrets (its README explains)
docker compose up -d
docker compose run --rm loader setup      # download + index ~197k events (~4 min)
docker compose run --rm loader validate   # 40 checks — confirms the data source
```

### 2. Start the backend

```bash
cd backend
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt         # Windows
cp .env.example .env
# set ELASTIC_PASSWORD to the SOC_APP_PASSWORD from infrastructure/elastic/.env
.venv/Scripts/python -m uvicorn app.main:app --reload --port 8000
```

Verify: <http://localhost:8000/api/system/health> → `"ok": true`.

### 3. Start the frontend

```bash
cd frontend
npm install
npm run dev                     # http://localhost:5173
```

Open <http://localhost:5173>. Create an investigation, click **Paste Event**
(use a built-in sample), then **Generate — New Events**.

---

## How it connects to local Elastic (Part 13)

The backend's **Elastic adapter** holds the credential and issues bounded
queries. The browser only ever makes same-origin `/api/*` calls (the Vite dev
server proxies `/api` → `:8000`). **Elasticsearch credentials never reach the
browser.** Every query the adapter sends carries a mandatory `@timestamp` range,
a `size` cap, a timeout, and a `track_total_hits` ceiling.

Point the backend at Elastic with a least-privilege read-only account or API
key (mint one with `cd infrastructure/elastic && docker compose run --rm loader
apikey`).

---

## Environment variables

**Backend** (`backend/.env`) — full table in `backend/README.md`:

```
ELASTIC_URL=http://localhost:9200
ELASTIC_USERNAME=soc_app
ELASTIC_PASSWORD=<from infrastructure/elastic/.env>
ELASTIC_INDEX_PATTERN=soc-events-*
AI_PROVIDER=openai               # "heuristic" | "openai" | "anthropic" | "ollama"
OPENAI_API_KEY=                  # required only for AI_PROVIDER=openai
OPENAI_MODEL=gpt-5.4
OPENAI_REASONING_EFFORT=low      # "" | low | medium | high
ANTHROPIC_API_KEY=               # required only for AI_PROVIDER=anthropic
ANTHROPIC_MODEL=claude-opus-4-8
```

`backend/.env` is git-ignored and is the only place a key belongs;
`backend/.env.example` is the committed template and must stay empty.

**Frontend** — none required; `/api` is proxied to the backend in dev.

---

## How the AI provider is configured (Part 15/16/19)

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
methods for generate-queries and evaluate-results — no single mega-prompt
(Part 15). Every AI output is validated before use, and the AI can only propose
**intents from a fixed catalog** and **entities taken from real events** — it
never emits backend query syntax.

**What leaves the machine when an LLM provider is enabled (Part 19).** Only
**normalized fields** — timestamp, user, host, IPs, process, command line,
entity IDs, hash, outcome, and the intent catalog. `raw_content` (the verbatim
source document) is never sent, and neither is the stored raw excerpt of a
query result; result evaluation sends the normalized summaries only, capped at
`AI_MAX_RESULTS_IN_CONTEXT` (default 50). With `AI_PROVIDER=heuristic`
**nothing leaves the machine at all**. `test_payload_never_contains_raw_content`
asserts the boundary.

**Trust boundaries (Part 16/17) are enforced in the data model**, not just
convention:

- `TimelineEvent.raw_content` is written once and never updated.
- `analyst_notes` and `ai_context` are separate columns; note endpoints write
  only the former, AI code paths write only the latter.
- Evaluations and pivots live in their own tables, clearly AI-authored.

---

## How the canonical event schema works (Part 7)

`app/schemas/canonical.py` defines `CanonicalEvent`. **Normalize what we can,
preserve what we cannot, never discard original evidence.** Only `timestamp` and
`raw_content` are required; every other field is optional so sparse events (a
login has no process; a process start has no destination IP) map cleanly.

The normalizer (`services/normalizer.py`) detects three input formats and maps
each onto the canonical schema:

- **ECS** — Elastic Common Schema (what our corpus and query results return)
- **windows_flat** — raw Windows event-log / NXLog JSON (`Channel`/`EventID`/…)
- **generic** — best-effort field discovery for anything else

The complete original event is always kept verbatim in `raw_content` (the "Raw
Content" pane), with `raw_content_format` and an `original_event_reference` back
to the source `index/_id`. Deterministic entity extraction populates the
investigation's entity index and drives coverage tracking.

---

## How query adapters work (Part 12)

The engine expresses investigative intent independent of any backend:

```python
QueryIntent(intent_key="process.powershell_by_user",
            params={"user": "pbeesly"},
            time_range=TimeWindow(gte=…, lte=…))
```

An adapter implements `translate(intent) -> TranslatedQuery` and
`execute(translated) -> AdapterExecutionResult`. The Elastic adapter is the only
module that knows Query DSL; it maps each intent key to a bounded `bool` query
and normalizes ECS hits back to canonical events. Intents that an adapter can't
translate are rejected before a query is ever persisted.

### Adding another SIEM connector in the future (Part 12)

1. Create `services/adapters/splunk.py` with a `SplunkAdapter(QueryAdapter)`:
   implement `translate` (intent → SPL), `execute` (run + normalize to
   `CanonicalEvent`), and `health`.
2. Register it: `register_adapter(SplunkAdapter())` in `adapters/__init__.py`.
3. Set a query's `data_source` to `"splunk"`.

Nothing in the engine, routers, AI providers, or frontend changes. The intent
catalog in `services/templates.py` is shared across all backends; each adapter
just needs a builder for the intent keys it supports.

---

## Query coverage — what "New Events" means (Part 2)

Coverage is **not** recency. When an event is added, the engine seeds one
`EventCoverage` row per *applicable investigative intent* (computed from the
event's populated fields), all initially uncovered.

- **Generate — New Events** targets only `(event, intent)` pairs with no query
  yet. It will not re-propose an angle already covered for an event, so repeated
  clicks don't regenerate the same queries.
- **Generate — All Events** reassesses the entire timeline and may produce
  new or overlapping queries; the UI labels it as the broader action.

Coverage rows advance through generated → executed → evaluated, giving each
event a real investigation state rather than a boolean "seen".

---

## Testing (Part 23)

87 tests, all passing (the 4 end-to-end tests need the local Elastic running):

```bash
cd backend && .venv/Scripts/python -m pytest tests/ -q
```

- **Unit** — normalization & raw-content preservation, entity extraction, intent
  translation & DSL bounds, coverage tracking, query-generation schema
  validation, result normalization, evaluation & pivot generation,
  pivot→query conversion, provenance edges.
- **API** — the full loop through FastAPI incl. analyst-note isolation from AI.
- **End-to-end (Scenario A & B)** against **real Elasticsearch**: suspicious
  login → generate → execute → evaluate → select → add to timeline; PowerShell →
  generate → execute → evaluate → pivot → new query → execute → evaluate → add
  evidence. These auto-skip if Elastic is down.

---

## Known limitations

- **Query execution is synchronous.** `POST …/execute` runs the query inline
  (bounded by timeout + size). Fine for the MVP's result sizes; a production
  build would move to async execution with a job/status model.
- **Result filtering is in-memory** over the stored result set (bounded by
  `MAX_RESULTS_PER_EXECUTION`). The *backend* count uses Elasticsearch's
  bounded `track_total_hits`, but re-querying the SIEM per filter keystroke is
  not implemented.
- **Single user, no auth.** No accounts, RBAC, or multi-analyst collaboration
  (explicitly out of scope, Part 22).
- **Heuristic provider is rule-based**, not an LLM. It is genuinely useful and
  deterministic, but an LLM provider produces richer reasoning. It exists so the
  product works with zero external dependencies and is fully testable.
- **One verified SIEM (Elastic).** Connectors for Splunk, Wazuh, CrowdStrike
  and SentinelOne are written but have not been tested against live systems.
- **"Go to Query"** (open in native SIEM UI) is deliberately not built (Part 3).
- **Timeline loads all events for an investigation** into the client (virtualized
  render). Fine for realistic case sizes; very large cases would need windowed
  fetching.
- **The OpenAI provider has been run against a live key** end-to-end (paste →
  generate → execute → evaluate → pivot → add to timeline) on `gpt-5.4` against
  the real Elastic dataset. **The Anthropic provider path** is validated by
  construction and by unit tests, but has not been exercised against a live
  Anthropic key in this build.
- **Limited LLM-cost controls.** Automation is bounded by per-pass caps
  (Settings › Automation), but there is no token budget, caching, or rate
  limiting, and line-by-line AI review reads every stored hit. Generation is
  ~20–60s and evaluation ~15–25s per call on `gpt-5.4`.

---

## Recommended next development steps

1. **Async query execution** — move `execute` to a job model
   (`running → complete/failed` with polling or SSE), so long SIEM queries don't
   block the request. The `QueryExecution` entity already models this.
2. **Exercise the Claude provider end-to-end** with a real key and add a small
   eval harness comparing heuristic vs Claude query/pivot quality on Scenarios
   A–D — this is the product's moat (Part 11), so measure it.
3. **Provenance visualization** — the graph is fully recorded; add a UI view of
   the `event → query → execution → evaluation → pivot → query` chain.
4. **Second adapter (Splunk)** to prove the seam under a genuinely different
   query language, and to force any Elastic-specific assumptions out of the
   engine.
5. **Session/logon-id correlation** in the intent library (the ECS data has
   `winlog.logon.id`) for tighter "activity during this session" pivots.
6. **Playbook library growth** — the intent templates are the accumulated-knowledge
   asset; add MITRE ATT&CK technique tags and per-intent success tracking.
```

## License

Cursor for SOC is open source under the
[Apache License 2.0](LICENSE). You can use, modify, self-host and redistribute
it, commercially or otherwise.

Contributions are welcome under the same license; see
[CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately per
[SECURITY.md](SECURITY.md).

This is a defensive security tool intended for authorized use, security research,
and education.
