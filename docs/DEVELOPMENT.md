# Development

The quickest way to run everything is the one-command start in the [README](../README.md#quick-start). This page is for working on the code.

## Running without Docker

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
(use a built-in sample), then **Investigate**.

---

## How it connects to local Elastic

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

## Testing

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

## Recommended next development steps

1. **Async query execution** — move `execute` to a job model
   (`running → complete/failed` with polling or SSE), so long SIEM queries don't
   block the request. The `QueryExecution` entity already models this.
2. **Exercise the Claude provider end-to-end** with a real key and add a small
   eval harness comparing heuristic vs Claude query/pivot quality on Scenarios
   A–D — this is the product's moat, so measure it.
3. **Provenance visualization** — the graph is fully recorded; add a UI view of
   the `event → query → execution → evaluation → pivot → query` chain.
4. **Second adapter (Splunk)** to prove the seam under a genuinely different
   query language, and to force any Elastic-specific assumptions out of the
   engine.
5. **Session/logon-id correlation** in the intent library (the ECS data has
   `winlog.logon.id`) for tighter "activity during this session" pivots.
6. **Playbook library growth** — the intent templates are the accumulated-knowledge
   asset; add MITRE ATT&CK technique tags and per-intent success tracking.
