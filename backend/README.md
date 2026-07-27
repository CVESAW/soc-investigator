# SOC Tool — Backend

FastAPI service that is the **only** thing allowed to talk to Elasticsearch and
the AI provider. The React frontend talks exclusively to this backend.

```
React frontend  ──HTTP──▶  FastAPI backend  ──▶  Elastic adapter  ──▶  Elasticsearch
                               │
                               └──▶  AI provider (heuristic | OpenAI | Claude)
```

## Why Python/FastAPI (Part 20)

Chosen over Node for three concrete reasons in this codebase:

1. **The Elastic environment is already Python.** `infrastructure/elastic`
   ships a dependency-free stdlib ES client and an ECS-aware normalizer. The
   backend reuses that exact normalization logic (same field rules, same
   taxonomy) instead of reimplementing it — one source of truth for "what does
   this event mean".
2. **Structured AI output.** Pydantic + the vendor SDKs' native structured
   output (OpenAI `responses.parse`, Anthropic `messages.parse`) give
   schema-checked LLM output with almost no glue. Every AI result is a
   validated Pydantic model before the engine touches it (Part 15).
3. **SQLAlchemy** models the provenance graph as first-class typed entities
   (Part 14), not JSON blobs.

## Run

```bash
cd backend
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt      # Windows
# source .venv/bin/activate && pip install -r requirements.txt   # macOS/Linux

cp .env.example .env      # then set ELASTIC_PASSWORD (from infrastructure/elastic/.env)
.venv/Scripts/python -m uvicorn app.main:app --reload --port 8000
```

Open <http://localhost:8000/docs> for the live API.

## Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `ELASTIC_URL` | `http://localhost:9200` | SIEM endpoint |
| `ELASTIC_USERNAME` / `ELASTIC_PASSWORD` | `soc_app` / — | Read-only ES account (from the Elastic setup) |
| `ELASTIC_API_KEY` | — | Preferred over basic auth when set |
| `ELASTIC_INDEX_PATTERN` | `soc-events-*` | What the adapter queries |
| `MAX_RESULTS_PER_EXECUTION` | `1000` | Cap on results stored per execution |
| `TRACK_TOTAL_HITS` | `50000` | Count exactly up to N, then "N+" |
| `AI_PROVIDER` | `heuristic` | `heuristic` (offline default), `openai`, or `anthropic` |
| `OPENAI_API_KEY` | — | Required for `AI_PROVIDER=openai` |
| `OPENAI_MODEL` | `gpt-5.4` | OpenAI model |
| `OPENAI_BASE_URL` | — | Azure / gateway / OpenAI-compatible host |
| `OPENAI_REASONING_EFFORT` | `low` | `""`, `low`, `medium`, `high` (gpt-5 / o-series) |
| `OPENAI_MAX_OUTPUT_TOKENS` | `8000` | Cap per AI call |
| `OPENAI_TIMEOUT_SECONDS` | `90` | Per-request timeout |
| `ANTHROPIC_API_KEY` | — | Required for `AI_PROVIDER=anthropic` |
| `ANTHROPIC_MODEL` | `claude-opus-4-8` | Claude model |
| `AI_FALLBACK_TO_HEURISTIC` | `true` | Fall back to the heuristic engine on LLM error |

**The Elastic credential lives only here.** It is never sent to the browser.

## Tests

```bash
.venv/Scripts/python -m pytest tests/ -q          # all 40
.venv/Scripts/python -m pytest -m "not e2e" -q    # skip the live-Elastic scenarios
```

`test_e2e_elastic.py` (Part 23 Scenarios A & B) runs against the real local
Elasticsearch and auto-skips when it is unreachable.

## Layout

```
app/
  config.py              settings (pydantic-settings)
  db.py, models.py       SQLite + SQLAlchemy domain model (Part 14)
  main.py                FastAPI app + CORS
  schemas/               canonical event, intents, AI contracts, API bodies
  services/
    normalizer.py        raw event -> canonical (ECS / Windows-flat / generic)
    templates.py         investigative intent library (the playbook seed)
    engine.py            investigations, timeline, event promotion
    query_engine.py      generate / execute / evaluate / pivot lifecycle
    provenance.py        provenance graph edges
    adapters/            QueryAdapter interface + Elastic adapter
    ai/                  AIProvider interface + heuristic + OpenAI + Anthropic
  routers/               HTTP endpoints
  serializers.py         ORM -> JSON
tests/                   unit + API + e2e
```

See the root `README.md` for the full architecture and the investigation loop.
