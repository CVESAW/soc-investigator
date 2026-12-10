# Architecture details

The overview diagram is in the [README](../README.md#architecture). This page covers the internals.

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
│   │   ├── models.py            SQLAlchemy domain model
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

## Technology choices and rationale

| Layer | Choice | Why |
|---|---|---|
| Backend | **Python / FastAPI** | Reuses the Elastic env's ECS normalizer; Pydantic gives validated AI output for free; SQLAlchemy models provenance as typed entities. Full rationale in `backend/README.md`. |
| Database | **SQLite** (SQLAlchemy) | Local-first, zero-config, first-class entities. No Postgres until there's a concrete reason. |
| AI | **OpenAI** (Responses API, strict Structured Outputs) or **Anthropic Claude** (`messages.parse`) | Validated structured output against Pydantic schemas. Behind the `AIProvider` seam so a local/customer-hosted model can replace either. A deterministic heuristic provider works with no key at all. |
| SIEM | **Elasticsearch** via an adapter | First data source; the engine is vendor-neutral. |
| Frontend | **React + TypeScript + Vite** | Standard, fast on a laptop. |
| Layout | **react-resizable-panels** | The three-pane resizable/collapsible workspace. |
| Virtualization | **@tanstack/react-virtual** | Timeline and result lists render only visible rows — handles large sets without thousands of DOM nodes. |

The UI deliberately uses a hand-built operational design system rather than a
generic component kit. It is a dense, dark, forensic-timeline layout — not a chat window.

---

## How the canonical event schema works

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

## How query adapters work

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

### Adding another SIEM connector in the future

1. Create `services/adapters/splunk.py` with a `SplunkAdapter(QueryAdapter)`:
   implement `translate` (intent → SPL), `execute` (run + normalize to
   `CanonicalEvent`), and `health`.
2. Register it: `register_adapter(SplunkAdapter())` in `adapters/__init__.py`.
3. Set a query's `data_source` to `"splunk"`.

Nothing in the engine, routers, AI providers, or frontend changes. The intent
catalog in `services/templates.py` is shared across all backends; each adapter
just needs a builder for the intent keys it supports.

---

## Query coverage — what "New Events" means

Coverage is **not** recency. When an event is added, the engine seeds one
`EventCoverage` row per *applicable investigative intent* (computed from the
event's populated fields), all initially uncovered.

- **Investigate** (new angles, the default) targets only `(event, intent)` pairs with no query
  yet. It will not re-propose an angle already covered for an event, so repeated
  clicks don't regenerate the same queries.
- **Reassess entire timeline** reassesses the entire timeline and may produce
  new or overlapping queries; the UI labels it as the broader action.

Coverage rows advance through generated → executed → evaluated, giving each
event a real investigation state rather than a boolean "seen".
