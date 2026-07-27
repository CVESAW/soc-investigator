# Query reference

Twenty-two queries that prove the environment works and demonstrate every pivot
the product needs. They live in [`queries/query-pack.json`](queries/query-pack.json)
as executable JSON — the same file the validator reads, so the documentation and
the test suite cannot drift apart.

```bash
docker compose run --rm loader queries              # run them all
docker compose run --rm loader queries --id Q13 --show 3   # one, with sample hits
```

Every hit count below was measured against the loaded corpus.

---

## Results

| # | Query | Requirement | Hits |
|---|---|---|---:|
| Q01 | Authentication events for a specific user | Auth events for a user | 26 |
| Q02 | Suspicious login — the seed event | Initial event, Scenario A | 3 |
| Q03 | All logins within a time range | Logins in a time range | 27 |
| Q04 | Other logins from the same source IP | Same source IP pivot | 18 |
| Q05 | All activity by the user in the session window | Session window pivot | 13 |
| Q06 | All activity on a host | Activity on a host | 121 |
| Q07 | Related devices — hosts a user appears on | Related devices | 130 |
| Q08 | Similar suspicious logins for other users | Similar activity, other users | 15 |
| Q09 | All PowerShell activity | PowerShell activity | 41,633 |
| Q10 | PowerShell by a specific user | Same user pivot | 8,644 |
| Q11 | PowerShell on the same host | Same host pivot | 8,608 |
| Q12 | PowerShell in a configurable time window | Time window pivot | 2 |
| Q13 | Children of a process | Parent/child relationships | 50 |
| Q14 | Full process tree around one process | Process tree | 334 |
| Q15 | Process execution by a user | Process execution by a user | 345 |
| Q16 | Network activity for a host | Network activity for a host | 2,354 |
| Q17 | Every event involving an IP address | Events involving an IP | 18 |
| Q18 | DNS resolutions and the requesting process | DNS/network activity | 358 |
| Q19 | File / hash pivot | File/hash information | 2 |
| Q20 | Encoded PowerShell across users | Similar activity, other users | 7 |
| Q21 | Large result set, page 1 of a deep scroll | Pagination / limits | 50,000+ |
| Q22 | Corpus shape | Event types available | 197,428 |

Latency across the whole pack: **4–90 ms**.

---

## Time placeholders

Queries with a time-window pivot (Q03, Q05, Q12) do not hardcode dates. They
declare an `anchor` query, and the runner substitutes `{{ANCHOR}}`,
`{{ANCHOR-30m}}`, `{{ANCHOR+2h}}` against the newest matching document.

Two reasons this matters. First, the pack keeps working whether
`SHIFT_TIMESTAMPS` is `false` (2020 timestamps) or `true` (shifted to now).
Second, it is exactly how the product builds a pivot: *"give me ±30 minutes
around **this** event"*, not around an absolute wall-clock time.

`{{CAPTURE:name}}` works the same way for non-time values — Q14 uses it to pull
a `process.entity_id` out of the anchor document and expand the process tree
around it.

---

## Scenario A — suspicious login

An analyst pastes a logon event into a new investigation. These are the queries
the AI should generate, in the order it should generate them.

### The seed — Q02

Successful logons from outside RFC1918. `source.ip` is an `ip`-typed field, so
CIDR notation works directly in a `term` query.

**KQL**
```
event.category : "authentication" and event.outcome : "success"
  and not source.ip : (10.0.0.0/8 or 172.16.0.0/12 or 192.168.0.0/16)
```

**DSL**
```json
{
  "size": 20,
  "sort": [{ "@timestamp": "desc" }],
  "query": { "bool": {
    "filter": [
      { "term": { "event.category": "authentication" } },
      { "term": { "event.outcome": "success" } },
      { "exists": { "field": "source.ip" } }
    ],
    "must_not": [
      { "term": { "source.ip": "10.0.0.0/8" } },
      { "term": { "source.ip": "172.16.0.0/12" } },
      { "term": { "source.ip": "192.168.0.0/16" } },
      { "term": { "source.ip": "127.0.0.0/8" } },
      { "term": { "source.ip": "::1" } },
      { "term": { "source.ip": "fe80::/10" } }
    ]
  }}
}
```

**3 hits** — `tflenderson` and `rhoward` authenticating from `45.77.65.211`.

### Pivot: other logins by the same user — Q01

```
event.category : "authentication" and user.name : "tflenderson"
```
**26 hits.** Interactive logons across the baseline week, then the anomalous
RemoteInteractive from the external address.

### Pivot: logins from the same source IP — Q04

The pivot that turns one suspicious login into a password-spray finding. The
aggregation does the work; the 5 returned documents are just a preview.

```json
{
  "size": 5,
  "query": { "bool": { "filter": [
    { "term": { "event.category": "authentication" } },
    { "term": { "source.ip": "45.77.65.211" } }
  ]}},
  "aggs": {
    "per_user": {
      "terms": { "field": "user.name", "size": 20 },
      "aggs": { "per_outcome": { "terms": { "field": "event.outcome" } } }
    }
  }
}
```

**18 hits across 5 accounts** — 15 failures, 3 successes. The shape of a spray.

### Pivot: activity during the session window — Q05

Everything the account did from 5 minutes before the logon to 2 hours after.
Note `related.user` rather than `user.name`: it also matches events where the
account appears as a target or a secondary principal.

```json
{
  "size": 100,
  "sort": [{ "@timestamp": "asc" }],
  "query": { "bool": { "filter": [
    { "term": { "related.user": "tflenderson" } },
    { "range": { "@timestamp": { "gte": "{{ANCHOR-5m}}", "lte": "{{ANCHOR+2h}}" } } }
  ]}},
  "aggs": { "by_category": { "terms": { "field": "event.category" } } }
}
```

**13 hits** — the logon, `explorer.exe`, the encoded PowerShell, the script
block, the DNS lookup, six C2 beacons, and `rundll32.exe`. The whole intrusion
on one host, in order.

### Pivot: same device — Q06

```
host.name : "reception.dmevals.local"
```
**121 hits.** Aggregated by `event.action` and `user.name`.

Prefer `host.id` when the pivot must survive a rename — it is a stable UUIDv5 of
the FQDN, identical across every dataset in the corpus.

### Pivot: related devices — Q07

```json
{
  "size": 0,
  "query": { "term": { "related.user": "tflenderson" } },
  "aggs": { "hosts": {
    "terms": { "field": "host.name", "size": 20 },
    "aggs": { "last_seen": { "max": { "field": "@timestamp" } } }
  }}
}
```

**130 hits over 3 hosts.** `related.hosts` also catches a machine named as a
logon source workstation or a resolved DNS name, not just the host that emitted
the event.

### Pivot: similar activity for other users — Q08

Finds the rest of the spray **without knowing the attacker IP** — the shape of
the attack, not its indicator.

```json
{
  "size": 0,
  "query": { "bool": {
    "filter": [
      { "term": { "event.category": "authentication" } },
      { "term": { "event.outcome": "failure" } },
      { "exists": { "field": "source.ip" } }
    ],
    "must_not": [
      { "term": { "source.ip": "10.0.0.0/8" } },
      { "term": { "source.ip": "172.16.0.0/12" } },
      { "term": { "source.ip": "192.168.0.0/16" } }
    ]
  }},
  "aggs": { "targeted_users": {
    "terms": { "field": "user.name", "size": 25 },
    "aggs": {
      "source_ips": { "terms": { "field": "source.ip", "size": 5 } },
      "first_seen": { "min": { "field": "@timestamp" } },
      "last_seen":  { "max": { "field": "@timestamp" } }
    }
  }}
}
```

**15 hits across 5 accounts, all from one address.**

---

## Scenario B — suspicious PowerShell

### The seed — Q09

PowerShell is recorded on two channels with different event IDs; a query that
checks only one misses half the evidence.

```
event.dataset : ("windows.powershell" or "windows.powershell_operational")
  or process.name : "powershell.exe"
```

**41,633 hits.** Script blocks (4104), pipeline execution (4103), classic
pipeline details (800), and PowerShell process creations.

### Pivot: same user / same host — Q10, Q11

```
related.user : "pbeesly" and event.dataset : ("windows.powershell" or "windows.powershell_operational")
host.name : "scranton.dmevals.local" and event.dataset : (...)
```
**8,644** and **8,608 hits.**

### Pivot: configurable time window — Q12

Anchored on the first script block containing `DownloadString`, ±30 minutes.

```json
{
  "size": 50,
  "sort": [{ "@timestamp": "asc" }],
  "query": { "bool": { "filter": [
    { "terms": { "event.dataset": ["windows.powershell", "windows.powershell_operational"] } },
    { "range": { "@timestamp": { "gte": "{{ANCHOR-30m}}", "lte": "{{ANCHOR+30m}}" } } }
  ]}}
}
```

**2 hits** — and both matter: the encoded payload on `reception`, and the same
payload on `warehouse` 25 minutes later under a different account. A narrow
result that surfaces the lateral movement. Widen the offsets to widen the pivot.

### Pivot: process tree — Q13 and Q14

**Down one level** (Q13) — children of PowerShell, by name:

```
event.category : "process" and event.type : "start" and process.parent.name : "powershell.exe"
```
**50 hits.**

**The full tree** (Q14) — one request returning the process, its parent and its
children, by matching an entity id in either position:

```json
{
  "size": 50,
  "sort": [{ "@timestamp": "asc" }],
  "query": { "bool": {
    "should": [
      { "term": { "process.entity_id":        "{{CAPTURE:entity_id}}" } },
      { "term": { "process.parent.entity_id": "{{CAPTURE:entity_id}}" } }
    ],
    "minimum_should_match": 1
  }}
}
```

**334 hits.** This is the query the product's process-tree pivot should emit.

> **Join on `process.entity_id`, not on `process.pid`.** PIDs are recycled
> within minutes on a busy Windows host, so a PID join silently merges unrelated
> processes. `process.entity_id` is Sysmon's ProcessGuid — globally unique, and
> present on 73% of documents. Fall back to
> `pid + host.id + a bounded time window` only when the GUID is absent (Security
> 4688 has no GUID).

### Pivot: related process executions — Q15

```
event.category : "process" and event.type : "start" and related.user : "pbeesly"
```
**345 hits**, aggregated by `process.name`. Covers Sysmon 1 and Security 4688 in
one query because both normalise to the same `event.category`/`event.type`.

### Pivot: network activity — Q16, Q18

```
host.name : "scranton.dmevals.local" and event.category : "network"
```
**2,354 hits**, aggregated by destination IP, DNS name and requesting process.

Q18 isolates DNS and excludes the two resolver processes that generate most of
the noise:

```json
{
  "query": { "bool": {
    "filter": [{ "exists": { "field": "dns.question.name" } }],
    "must_not": [{ "terms": { "process.name": ["svchost.exe", "dns.exe"] } }]
  }},
  "aggs": { "queried": { "terms": { "field": "dns.question.name", "size": 20 } } }
}
```
**358 hits.**

To scope network activity to a *specific process* rather than the host, filter
on `process.entity_id` — Sysmon 3 and Sysmon 22 both carry it.

### Pivot: file and hash — Q19

```
related.hash : "0df38a55d940f498478eb03683c94d4584236e100125b526a67650ba54df4ae4"
```

**2 hits** — the SHA-256 of the APT29 first-stage payload, matched wherever it
appears. `related.hash` collects MD5, SHA-1, SHA-256 and IMPHASH from process,
file and DLL positions, so one term query covers all of them.

### Pivot: similar activity across other users — Q20

```json
{
  "query": { "bool": {
    "should": [
      { "wildcard": { "process.command_line": { "value": "*-enc *", "case_insensitive": true } } },
      { "wildcard": { "process.command_line": { "value": "*-encodedcommand*", "case_insensitive": true } } },
      { "wildcard": { "powershell.file.script_block_text": { "value": "*frombase64string*", "case_insensitive": true } } },
      { "wildcard": { "powershell.file.script_block_text": { "value": "*downloadstring*", "case_insensitive": true } } }
    ],
    "minimum_should_match": 1
  }},
  "aggs": {
    "users": { "terms": { "field": "user.name", "size": 15 } },
    "hosts": { "terms": { "field": "host.name", "size": 15 } }
  }
}
```

**7 hits across 3 users on 3 hosts** — the two synthetic intrusion hosts, *and*
`pbeesly` on `scranton` from the real APT29 capture. The pattern query finds
tradecraft in both datasets without either being named.

`process.command_line` and `powershell.file.script_block_text` are mapped as
Elasticsearch's **`wildcard`** type, which is purpose-built for leading-wildcard
matching on long strings. The same pattern against a plain `keyword` field would
scan every term.

---

## Non-functional

### Q21 — pagination and result limits

```json
{
  "size": 100,
  "track_total_hits": 50000,
  "sort": [{ "@timestamp": "desc" }, { "event.id": "asc" }],
  "query": { "match_all": {} }
}
```

Returns `{"value": 50000, "relation": "gte"}` — "at least 50,000". Bounding the
count this way is much cheaper than an exact total and is what the UI should
render as "50,000+". The tiebreaker on `event.id` makes `search_after` paging
deterministic. See [API.md §6](API.md#6-pagination) for the full pagination
strategy including point-in-time.

### Q22 — corpus introspection

One aggregation-only request describing the whole corpus: datasets, categories,
actions, users, hosts and time span. A good backing call for a "what can I
query?" affordance, and a cheap way for the AI to ground its query generation in
fields that actually exist.

---

## Writing new queries

1. **Filter, do not score.** Use `bool.filter`, never `bool.must`, unless you
   genuinely want relevance ranking. Filters are cached and skip scoring.
2. **Always carry a time range.** It is the cheapest and most effective bound
   available. Make it mandatory in the adapter.
3. **Sort with a tiebreaker.** `@timestamp` is not unique in this corpus.
4. **Reach for `related.*` for entity pivots.** `related.ip` matches source,
   destination and resolved DNS answers in one term. `related.user` matches the
   subject, the target and PowerShell's connected user.
5. **Query `event.dataset`, never `winlog.channel`.** The source emitted both
   `Security` and `security`; `winlog.channel` preserves that, `event.dataset`
   normalises it.
6. **Query `event.category` / `event.action`, not `event.code`.** Windows event
   IDs are source-specific. The normalised taxonomy is what a Splunk or
   SentinelOne connector can also produce.
7. **Exclude `event.original` from list views.** `"_source": {"excludes":
   ["event.original"]}` roughly halves the response size. Fetch it when the
   analyst opens the Raw Content pane.
8. **Aggregate before you fetch.** For pivot suggestions, `size: 0` plus a
   `terms` aggregation is far cheaper than fetching documents you will discard.

Field names, types and coverage percentages are in
[DATASET.md §5](DATASET.md#5-field-reference).
