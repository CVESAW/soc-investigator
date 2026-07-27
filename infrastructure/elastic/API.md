# API access

How the SOC Tool backend talks to this Elasticsearch instance: endpoints,
authentication, request and response shapes, pagination, result-size handling,
and the adapter boundary that keeps Elastic replaceable by Splunk, SentinelOne
and others.

---

## 1. Connection details

| | Value |
|---|---|
| Elasticsearch base URL | `http://localhost:9200` |
| Kibana base URL | `http://localhost:5601` |
| From another container on the Compose network | `http://elasticsearch:9200` / `http://kibana:5601` |
| Index pattern to query | `soc-events-*` |
| Convenience alias | `soc-events` |
| Time field | `@timestamp` |
| Transport | HTTP (TLS disabled for local dev — see README §11) |
| Elasticsearch version | 9.4.4 |

The backend queries **`soc-events-*`**, not an individual index. New datasets
(day2, future sources) appear automatically without a config change.

---

## 2. Authentication

Elasticsearch security is **enabled**. Every request needs credentials;
anonymous requests get `401`. Three identities exist:

| Identity | Use | Privileges |
|---|---|---|
| `elastic` | Administration, the loader scripts, Kibana login | superuser — **never** put this in the backend |
| `soc_app` | The backend service | `read` + `view_index_metadata` on `soc-events-*` only |
| API key | The backend service (**preferred**) | Same, intersected with `soc_app_reader` |

### Recommended: an API key

```bash
docker compose run --rm loader apikey --name soc-tool-backend --expiration 90d
```

```
id       : xR9k...
api_key  : Qm5t...
encoded  : eFI5ay...    <- base64(id:api_key), use this
```

The `encoded` value is shown **once**. Put it in the backend's environment as
`ELASTIC_API_KEY` and send:

```
Authorization: ApiKey <encoded>
```

API keys are preferred over the username/password because they are
independently revocable (`DELETE /_security/api_key`), expire on their own, are
scoped by `role_descriptors` that can only ever *narrow* the creator's
privileges, and are auditable per key.

### Fallback: basic auth

```
Authorization: Basic base64(soc_app:<SOC_APP_PASSWORD>)
```

### Node.js

```ts
import { Client } from '@elastic/elasticsearch';

export const es = new Client({
  node: process.env.ELASTIC_URL ?? 'http://localhost:9200',
  auth: { apiKey: process.env.ELASTIC_API_KEY! },
  requestTimeout: 30_000,
  maxRetries: 2,
});
```

### Python

```python
from elasticsearch import Elasticsearch

es = Elasticsearch(
    os.environ.get("ELASTIC_URL", "http://localhost:9200"),
    api_key=os.environ["ELASTIC_API_KEY"],
    request_timeout=30,
    max_retries=2,
)
```

> Pin the client to the 9.x major line to match the server.

### Why the frontend must not connect directly

The React application must never hold Elasticsearch credentials or open a
connection to port 9200. Elasticsearch's authorisation model is index-level: a
credential that can read one investigation's events can read **every**
investigation's events. It has no per-investigation scoping, no query-cost
ceiling, and no way to prevent a browser issuing `match_all` with
`size: 10000` and exfiltrating the corpus. A key shipped to the browser is a
key given to the user.

Every query therefore goes through the backend, which:

1. Holds the only credential, server-side.
2. Authorises the request against the product's own model (does this analyst
   have this investigation?).
3. **Bounds** the query — enforces a maximum `size`, a mandatory time range, a
   `timeout`, and `terminate_after` — before it reaches Elasticsearch.
4. Normalises results into the canonical timeline schema.
5. Records what was executed, by whom, for the investigation audit trail.

This is also the layer at which Splunk or SentinelOne slot in later (§8).

---

## 3. Core endpoints

| Purpose | Method + path |
|---|---|
| Health | `GET /_cluster/health` |
| **Search** | `POST /soc-events-*/_search` |
| Count only | `POST /soc-events-*/_count` |
| Fetch one event by id | `GET /soc-events-*/_doc/{id}` |
| Available fields | `GET /soc-events-*/_field_caps?fields=*` |
| Field value suggestions | `POST /soc-events-*/_search` with a `terms` aggregation |
| Open point-in-time | `POST /_pit?index=soc-events-*&keep_alive=2m` |
| Close point-in-time | `DELETE /_pit` |
| Validate a query before running it | `POST /soc-events-*/_validate/query?explain=true` |
| ES\|QL (tabular) | `POST /_query` |
| Async search (long queries) | `POST /soc-events-*/_async_search` |
| Cancel a running search | `POST /_tasks/{task_id}/_cancel` |

Kibana is a developer tool, not a runtime dependency. The backend needs
Elasticsearch only.

---

## 4. Query languages

Three are available; the adapter should be able to emit the first two.

### Query DSL (JSON) — the primary interface

Fully expressive, composable, and what the client libraries speak natively. All
22 queries in `queries/query-pack.json` are DSL.

### KQL — for analyst-authored and AI-generated queries

KQL is what analysts read and write, and what Kibana's bar accepts. It is
concise and is a good target for AI query generation. Elasticsearch's `_search`
does not parse KQL directly — send it as a `query_string`, or convert it in the
backend:

```json
{
  "query": {
    "query_string": {
      "query": "event.category:authentication and user.name:pbeesly",
      "default_field": "*"
    }
  }
}
```

Store the KQL the AI generated **and** the DSL actually executed. The analyst
should see the readable form; the audit trail needs the exact form.

### ES|QL — for aggregate and pivot summaries

Piped, tabular, returns columns and rows rather than documents. Good for the
"evaluate results" step where the AI wants a summary rather than raw events.

```bash
curl -X POST -H 'Authorization: ApiKey <encoded>' \
     -H 'Content-Type: application/json' \
     'http://localhost:9200/_query' -d '{
  "query": "FROM soc-events-* | WHERE event.category == \"authentication\" | STATS logons = COUNT(*) BY user.name, event.outcome | SORT logons DESC | LIMIT 10"
}'
```

```json
{
  "columns": [
    {"name": "logons", "type": "long"},
    {"name": "user.name", "type": "keyword"},
    {"name": "event.outcome", "type": "keyword"}
  ],
  "values": [[297, "newyork$", "success"], [130, "tflenderson", "success"]]
}
```

---

## 5. Request and response shapes

### A typical investigation query

```http
POST /soc-events-*/_search
Authorization: ApiKey <encoded>
Content-Type: application/json
```

```json
{
  "size": 50,
  "track_total_hits": 10000,
  "timeout": "30s",
  "sort": [{ "@timestamp": "desc" }, { "event.id": "asc" }],
  "query": {
    "bool": {
      "filter": [
        { "term":  { "related.user": "pbeesly" } },
        { "terms": { "event.category": ["process", "network"] } },
        { "range": { "@timestamp": {
            "gte": "2020-05-02T02:50:00Z",
            "lte": "2020-05-02T03:30:00Z"
        }}}
      ]
    }
  },
  "_source": {
    "excludes": ["event.original"]
  }
}
```

Notes that matter in production:

- **`filter`, not `must`.** Filter clauses skip scoring and are cacheable. For
  investigation queries relevance ranking is meaningless — order by time.
- **A tiebreaker in `sort`.** `@timestamp` alone is not unique; without a second
  key, `search_after` can skip or repeat documents.
- **`_source.excludes: ["event.original"]`** on list views. The raw event
  averages ~1.5 KB; excluding it roughly halves the response. Fetch it only when
  the analyst opens the Raw Content pane.
- **`timeout` and `track_total_hits`.** See §7.

### Response

```json
{
  "took": 13,
  "timed_out": false,
  "_shards": { "total": 2, "successful": 2, "skipped": 0, "failed": 0 },
  "hits": {
    "total": { "value": 345, "relation": "eq" },
    "max_score": null,
    "hits": [
      {
        "_index": "soc-events-apt29-day1",
        "_id": "8b9e3c68070b1fdeda1f9fa74864f3f6e524e690",
        "_score": null,
        "_source": {
          "@timestamp": "2020-05-02T03:02:04.324Z",
          "event": {
            "id": "8b9e3c68070b1fdeda1f9fa74864f3f6e524e690",
            "kind": "event",
            "category": ["process"],
            "type": ["start"],
            "action": "process-created",
            "code": "1",
            "dataset": "windows.sysmon_operational",
            "provider": "Microsoft-Windows-Sysmon"
          },
          "host": {
            "name": "scranton.dmevals.local",
            "hostname": "scranton",
            "id": "60a51866-679d-556e-ba63-7488895d9c5d"
          },
          "user": { "name": "pbeesly", "domain": "dmevals" },
          "process": {
            "name": "sdelete64.exe",
            "executable": "C:\\Program Files\\SysinternalsSuite\\sdelete64.exe",
            "command_line": "\"C:\\Program Files\\SysinternalsSuite\\sdelete64.exe\" /accepteula ...",
            "pid": 4140,
            "entity_id": "{47ab858c-e2ac-5eac-cb03-000000000400}",
            "hash": { "sha256": "feec1457836a5f84291215a2a003fcde674e7e422df8c4ed6fe5bb3b679cdc87" },
            "parent": {
              "name": "powershell.exe",
              "pid": 3876,
              "entity_id": "{47ab858c-e23d-5eac-c603-000000000400}"
            }
          },
          "related": {
            "user": ["pbeesly"],
            "hosts": ["scranton", "scranton.dmevals.local"],
            "hash": ["2b5cb081721b8ba454713119be062491", "..."]
          },
          "event.original": "{\"@timestamp\":\"...\",\"Channel\":\"...\"}"
        },
        "sort": [1588388524324, "8b9e3c68070b1fdeda1f9fa74864f3f6e524e690"]
      }
    ]
  }
}
```

Fields the application depends on:

| | |
|---|---|
| `hits.hits[]._id` | Stable, deterministic. Use it as the timeline event key — it survives a reload. |
| `hits.hits[]._source` | The ECS document. Maps to the canonical timeline schema. |
| `hits.hits[]._source['event.original']` | The complete original event, as a JSON string. **This is the Raw Content pane.** Parse it client-side; do not re-derive it. |
| `hits.hits[].sort` | The cursor. Pass it back as `search_after` for the next page. |
| `hits.total.value` / `.relation` | `"eq"` = exact, `"gte"` = "at least this many" (see §7). |
| `took` | Milliseconds. Surface it — analysts calibrate against query cost. |
| `timed_out` | **Check this.** `true` means partial results returned with HTTP 200. |
| `_shards.failed` | Non-zero means partial results. Also HTTP 200. |

> `timed_out: true` and `_shards.failed > 0` both return **HTTP 200**. A backend
> that only checks the status code will silently present incomplete evidence to
> an analyst. Treat either as a degraded result and say so in the UI.

### Aggregations — for the "evaluate results" step

```json
{
  "size": 0,
  "query": { "term": { "related.ip": "45.77.65.211" } },
  "aggs": {
    "by_user":     { "terms": { "field": "user.name", "size": 20 } },
    "by_host":     { "terms": { "field": "host.name", "size": 20 } },
    "by_outcome":  { "terms": { "field": "event.outcome" } },
    "over_time":   { "date_histogram": { "field": "@timestamp", "fixed_interval": "5m" } }
  }
}
```

`size: 0` returns no documents — much cheaper than fetching hits you discard.
This is the right shape for generating pivot suggestions: aggregate first, then
propose the pivot, then fetch documents only when the analyst clicks.

---

## 6. Pagination

Three mechanisms. Pick by result size.

### `from` + `size` — small results only

```json
{ "from": 0, "size": 50, "sort": [{ "@timestamp": "desc" }] }
```

Simple, supports jumping to an arbitrary page. **Hard-capped at
`from + size <= 10000`** (`index.max_result_window`); beyond that Elasticsearch
returns an error. Cost also grows linearly with `from` — every shard collects
`from + size` documents and discards most.

Use for page 1 of an investigation results panel. Do not build "jump to page
500" on it.

### `search_after` — the default for investigations

```json
{
  "size": 100,
  "sort": [{ "@timestamp": "desc" }, { "event.id": "asc" }],
  "search_after": [1588388524324, "8b9e3c68070b1fdeda1f9fa74864f3f6e524e690"],
  "query": { "term": { "host.name": "scranton.dmevals.local" } }
}
```

Pass the previous page's last `sort` array back as `search_after`. Constant cost
per page, no depth limit. Forward-only — keep the cursors if you want a Back
button.

**The tiebreaker is mandatory.** `@timestamp` is not unique in this corpus
(events share a millisecond), so sorting on it alone makes page boundaries
non-deterministic. `event.id` is the deterministic per-document hash and works
without a point-in-time.

### `search_after` + point-in-time — for exports and large sweeps

```bash
# 1. open
POST /_pit?index=soc-events-*&keep_alive=2m
# -> { "id": "gcSHBAEXc29jLW..." }

# 2. page. Note: no index in the path; the PIT carries it.
POST /_search
{
  "size": 500,
  "pit": { "id": "gcSHBAEXc29jLW...", "keep_alive": "2m" },
  "sort": [{ "@timestamp": "desc" }, { "_shard_doc": "asc" }],
  "search_after": [ ... ]
}

# 3. always close
DELETE /_pit   { "id": "gcSHBAEXc29jLW..." }
```

A PIT freezes the view, so documents indexed mid-scroll cannot shift between
pages. It also unlocks `_shard_doc`, the cheapest possible tiebreaker. Each
response returns a `pit_id` — **use the returned one on the next request**, it
can change.

Always close the PIT in a `finally`. Open PITs hold segment references and cost
memory. This flow is exercised by `validate` (4 pages × 500 documents, all
unique).

> Do **not** use the legacy Scroll API. It is deprecated for this purpose and
> holds more state.

---

## 7. Large result sets

A single `related.ip` or `host.name` pivot can match six figures of events. The
backend must bound every query it forwards.

### Do not count exactly unless you need to

```json
{ "track_total_hits": 10000 }
```

- `true` — exact count. Forces a full match enumeration. Expensive.
- `false` — no count. Cheapest.
- **an integer (recommended)** — count exactly up to N, then stop.

With `10000`, a response of `{"value": 10000, "relation": "gte"}` means "at
least 10,000". Render that as **"10,000+ results"** and offer to narrow the
query. Query Q21 in the pack demonstrates this against a 197k corpus.

### Always bound the query

```json
{
  "size": 100,
  "timeout": "30s",
  "terminate_after": 100000,
  "track_total_hits": 10000,
  "query": {
    "bool": {
      "filter": [
        { "range": { "@timestamp": { "gte": "now-24h", "lte": "now" } } }
      ]
    }
  }
}
```

| Control | Effect |
|---|---|
| `size` | Documents returned. Cap at 100–500 for a UI panel. |
| `timeout` | Per-shard time budget. Returns partial results with `timed_out: true` rather than hanging the analyst. |
| `terminate_after` | Per-shard document ceiling. A hard stop on pathological queries. |
| `track_total_hits` | Bounds the counting cost. |
| `@timestamp` range | **The single most effective control.** Make it mandatory in the adapter. |

### Time range is not optional

Require every generated query to carry a range. An investigation is always
anchored to a moment; an unbounded query is almost always a mistake. The
adapter should inject the investigation's window if the AI omits it, and the
UI should show which window was applied.

### Long-running queries

For an export or a very wide sweep, use async search so the HTTP request does
not hold a connection open:

```
POST /soc-events-*/_async_search?wait_for_completion_timeout=2s
GET  /_async_search/{id}
DELETE /_async_search/{id}
```

Cancel an abandoned query with `POST /_tasks/{task_id}/_cancel` — the
`soc_app_reader` role includes `cancel_task` for exactly this.

### Error handling

| Status | Meaning | Backend response |
|---|---|---|
| `400` | Malformed query / unmapped field | Return the reason to the analyst — the AI can retry from it |
| `401` | Bad or missing credential | Fail loudly; do not retry |
| `403` | Credential lacks the privilege | Fail loudly; do not retry |
| `404` | Index pattern matches nothing | Distinguish "no data loaded" from "no results" |
| `429` | Rejected by a queue | Back off and retry with jitter |
| `503` | Cluster unavailable | Retry with backoff; mark the connector degraded |
| `200` + `timed_out: true` | **Partial results** | Surface as incomplete |
| `200` + `_shards.failed > 0` | **Partial results** | Surface as incomplete |

Validate a query before running it, which is useful for AI-generated queries:

```
POST /soc-events-*/_validate/query?explain=true
{ "query": { ... } }
```

---

## 8. The adapter boundary

Elastic is the MVP data source, not the architecture. Keep everything above
behind one interface so Splunk, SentinelOne and others slot in later.

```ts
export interface QueryConnector {
  readonly id: string;                 // 'elastic' | 'splunk' | 'sentinelone'
  readonly displayName: string;

  testConnection(): Promise<ConnectorHealth>;

  /** Fields this source can filter on, for query generation and validation. */
  describeSchema(): Promise<FieldDescriptor[]>;

  /** Execute one investigation query. */
  execute(query: NormalisedQuery, opts: ExecuteOptions): Promise<QueryResult>;

  /** Fetch the next page using an opaque cursor from a previous result. */
  fetchPage(cursor: PageCursor): Promise<QueryResult>;

  cancel(handle: QueryHandle): Promise<void>;
}

export interface QueryResult {
  events: TimelineEvent[];      // normalised to the canonical schema
  total: { value: number; exact: boolean };   // maps to hits.total.relation
  cursor?: PageCursor;          // opaque; wraps search_after + pit_id here
  tookMs: number;
  partial: boolean;             // timed_out || _shards.failed > 0
  nativeQuery: string;          // the DSL/SPL actually executed -- for the audit trail
}

export interface TimelineEvent {
  id: string;                   // hits._id
  timestamp: string;            // @timestamp
  raw: unknown;                 // parsed event.original -- the Raw Content pane
  normalised: CanonicalEvent;   // the product's own schema
  sourceConnectorId: string;
}
```

Three rules that keep this honest:

1. **`raw` is never derived.** It is the source's original event, verbatim.
   Elastic gives it to you in `event.original`; Splunk gives it in `_raw`;
   SentinelOne returns the original JSON object. The product's promise to
   preserve the complete original event depends on never reconstructing it.

2. **`cursor` is opaque to everything above the connector.** For Elastic it
   wraps `search_after` plus an optional `pit_id`. For Splunk it is a job SID
   plus an offset. The timeline UI must not know the difference.

3. **`total.exact` is a first-class field.** `track_total_hits` bounding means
   the count is frequently a lower bound, and "10,000+" is a materially
   different statement from "10,000". Do not flatten it to a number.

### Mapping ECS to the canonical timeline schema

The ECS fields this environment guarantees map cleanly onto the canonical
schema. Because ECS is already a normalisation layer, the Elastic adapter is
mostly a rename — which is exactly why it is a good first connector.

| Canonical field | ECS source | Available on |
|---|---|---|
| `timestamp` | `@timestamp` | 100% |
| `eventId` | `event.id` | 100% |
| `action` | `event.action` | 100% |
| `category` | `event.category[]` | 100% |
| `outcome` | `event.outcome` | audited events |
| `hostName` / `hostId` | `host.name` / `host.id` | 100% |
| `userName` | `user.name` | where an actor exists |
| `processName` / `processPath` / `commandLine` | `process.name` / `.executable` / `.command_line` | process events |
| `processId` / `parentProcessId` | `process.entity_id` / `process.parent.entity_id` | Sysmon 1 |
| `sourceIp` / `destinationIp` | `source.ip` / `destination.ip` | network + auth events |
| `fileHashes` | `process.hash.*` / `file.hash.*` | where hashed |
| `pivotableUsers` / `Hosts` / `Ips` / `Hashes` | `related.user` / `.hosts` / `.ip` / `.hash` | 100% where applicable |
| `raw` | `event.original` | 100% |

`related.*` is the single most useful group for the pivot engine: one term query
finds every event mentioning an entity in any position.

---

## 9. Verified examples

Every command below was run against this environment.

```bash
source .env    # for ELASTIC_PASSWORD
```

**Health**

```bash
curl -u "elastic:$ELASTIC_PASSWORD" http://localhost:9200/_cluster/health?pretty
```

**Authentication events for a user**

```bash
curl -u "elastic:$ELASTIC_PASSWORD" -H 'Content-Type: application/json' \
  'http://localhost:9200/soc-events-*/_search' -d '{
    "size": 5,
    "sort": [{"@timestamp": "desc"}],
    "query": { "bool": { "filter": [
      { "term": { "event.category": "authentication" } },
      { "term": { "user.name": "tflenderson" } }
    ]}},
    "_source": ["@timestamp","user.name","host.name","source.ip",
                "event.action","event.outcome","winlog.logon.type"]
  }'
```

**Everything involving an IP address**

```bash
curl -u "elastic:$ELASTIC_PASSWORD" -H 'Content-Type: application/json' \
  'http://localhost:9200/soc-events-*/_search' -d '{
    "size": 0,
    "track_total_hits": true,
    "query": { "term": { "related.ip": "45.77.65.211" } },
    "aggs": {
      "by_user": { "terms": { "field": "user.name" } },
      "by_outcome": { "terms": { "field": "event.outcome" } }
    }
  }'
```

**Process tree around one process**

```bash
curl -u "elastic:$ELASTIC_PASSWORD" -H 'Content-Type: application/json' \
  'http://localhost:9200/soc-events-*/_search' -d '{
    "size": 50,
    "sort": [{"@timestamp": "asc"}],
    "query": { "bool": { "should": [
      { "term": { "process.entity_id":        "{47ab858c-e13c-5eac-a903-000000000400}" } },
      { "term": { "process.parent.entity_id": "{47ab858c-e13c-5eac-a903-000000000400}" } }
    ], "minimum_should_match": 1 }},
    "_source": ["@timestamp","process.name","process.pid",
                "process.parent.name","process.command_line"]
  }'
```

**Fetch the raw original for one event**

```bash
curl -u "elastic:$ELASTIC_PASSWORD" \
  'http://localhost:9200/soc-events-*/_search?pretty' \
  -H 'Content-Type: application/json' -d '{
    "size": 1,
    "query": { "term": { "_id": "8b9e3c68070b1fdeda1f9fa74864f3f6e524e690" } },
    "_source": ["event.original"]
  }'
```

**Discover the queryable fields**

```bash
curl -u "elastic:$ELASTIC_PASSWORD" \
  'http://localhost:9200/soc-events-*/_field_caps?fields=*&pretty' | head -60
```

The full annotated set — with KQL equivalents, the requirement each satisfies
and expected hit counts — is in [`queries/query-pack.json`](queries/query-pack.json)
and [QUERIES.md](QUERIES.md), and is executable with
`docker compose run --rm loader queries`.
