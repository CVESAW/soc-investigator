# Cursor for SOC

![Cursor for SOC demo: paste an event, investigate, run the suggested queries, review the results](docs/screenshots/demo.gif)


We're at the stage now where, if all the available evidence sat behind an API
or in a pile of CSVs, you could probably just set Claude Code loose on an
investigation and watch it gather most of the evidence.

The problem is that investigations need a human in the loop, and need to keep
one there:

- **Humans still have an intuitive edge.** Sometimes something just looks wrong
  before you can say why.
- **Humans can check things a tool can't**, like the specific context of an
  organisation or its network.
- **Humans should still control important tasks such security analysis.**

So while I was playing around with using Claude Code to review (test) investigative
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

## Quick start

You need Docker, with roughly 5 GB of memory available to it. Nothing else has
to be installed.

```bash
git clone https://github.com/CVESAW/soc-investigator.git
cd soc-investigator
./quickstart.sh            # Windows (PowerShell): .\quickstart.ps1
```

The script is safe to re-run. It:

1. generates random local passwords for the Elastic stack (first run only);
2. starts Elasticsearch and Kibana, then downloads and indexes the
   [example dataset](#example-data) (first run only, about 4 minutes);
3. creates `backend/.env` if you don't have one;
4. builds and starts the backend and frontend.

Then open <http://localhost:5173>, create an investigation, click
**Paste Event** (there are built-in samples) and hit **Investigate**.

Out of the box it uses the offline rule-based engine, so it works with no API
key. To use an LLM, set `AI_PROVIDER` and the matching key in `backend/.env`
(see [AI providers](#ai-providers)) and run `docker compose up -d` again.

Everything binds to `127.0.0.1` only. To run the backend and frontend directly
on your machine instead of in Docker, see
[`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

---

## Walkthrough: from one suspicious PowerShell event to a 44-event timeline

This is a real investigation, start to finish, on the bundled APT29 dataset
(~197k events, loaded by `infrastructure/elastic`). It starts the way most
hunts start, with a broad search in the SIEM, and shows where Cursor for SOC
takes over.

Nothing here is specific to PowerShell or to this dataset. Any event you can
copy out of your SIEM as JSON is a valid starting point.

Click a step to open it.

<details>
<summary><b>1. Find a starting point in the SIEM (this is how I found the initial suspicious data, doesn't use the tool)</b></summary>

When I expect PowerShell abuse, the first thing I run in Kibana is a wide net
over the command line:

```
process.command_line : (
  *invoke-* OR
  *iex* OR
  *base64* OR
  *FromBase64String* OR
  *-enc* OR
  *encodedcommand* OR
  *DownloadString* OR
  *DownloadFile* OR
  *Net.WebClient* OR
  *Start-BitsTransfer* OR
  *ExecutionPolicy* OR
  *WindowStyle* OR
  *Reflection.Assembly* OR
  *GzipStream* OR
  *DeflateStream*
)
```

It covers the usual tells: download cradles (`DownloadString`, `Net.WebClient`,
`Start-BitsTransfer`), encoded or compressed payloads (`-enc`,
`FromBase64String`, `GzipStream`), in-memory loading (`Reflection.Assembly`,
`iex`), and the flags people use to hide a window or get round execution
policy. It is deliberately noisy. The point is to find one event worth pulling
on, not to be a detection rule.

On this dataset it returns 38 documents, and they are not subtle:
`powershell.exe -nop -w hidden` building a script block out of a
gzip-compressed, base64-encoded blob.

![Kibana Discover showing 38 hits of hidden, encoded PowerShell](docs/screenshots/walkthrough/01-kibana-hunt.png)

</details>

<details>
<summary><b>2. Copy the raw event</b></summary>

Open one of the hits, switch the document flyout to the **JSON** tab and use
**Copy to clipboard**. You want the whole document, not a few columns.

![Kibana document flyout on the JSON tab with Copy to clipboard](docs/screenshots/walkthrough/02-kibana-copy-json.png)

</details>

<details>
<summary><b>3. Paste it into Cursor for SOC</b></summary>

Create an investigation, click **Paste Event** and paste the JSON exactly as it
came out of Kibana. There is nothing to clean up first. The tool accepts ECS,
raw Windows event log JSON, or anything generic, and works out the fields
itself.

![Paste raw security event dialog with the copied JSON](docs/screenshots/walkthrough/03-paste-event.png)

Click **Normalize & add to timeline**. The event is mapped onto the canonical
schema (time, type, activity, user, host, IPs, process, command line) and
becomes the first row of the timeline. The original document is kept verbatim
as Raw Content and is never modified.

![Timeline with the single pasted PowerShell event for user pbeesly on host scranton](docs/screenshots/walkthrough/04-timeline-first-event.png)

</details>

<details>
<summary><b>4. Investigate</b></summary>

With one event on the timeline, the **Investigate** button lights up. The
number next to it (24 here) is how many investigative angles the timeline
raises that no query has covered yet.

![Investigate button with its tooltip: generate queries for investigative angles not yet covered by the timeline](docs/screenshots/walkthrough/05-investigate-button.png)

Click it and the AI proposes a set of pivots from the data it can see. From
this one event it suggested nine, each tied to a named intent and to the
question it is meant to answer:

| Query | Question |
|---|---|
| Host-wide activity on scranton around the event | scope hosts |
| Authentication pattern for pbeesly | scope accounts |
| Remote administration activity involving the host | lateral movement |
| Process executions by pbeesly around the event | execution |
| Other PowerShell activity by pbeesly | execution |
| PowerShell network activity | c2 |
| Service-based persistence changes on scranton | persistence |
| Scheduled task persistence on scranton | persistence |
| Remote terminal access involving scranton | lateral movement |

![Nine suggested queries, all in the ready state](docs/screenshots/walkthrough/06-suggested-queries.png)

These are proposals. Nothing has touched the SIEM yet. The AI picks intents
from a fixed catalogue and fills them with entities taken from your events; it
never writes raw query syntax, and every query is bounded by a time range, a
size cap and a timeout.

</details>

<details>
<summary><b>5. Run the queries</b></summary>

You can run queries one at a time, or tick the header checkbox and run the lot.
Here I select all nine and click **Run**. **Reject** drops any you don't want.

![All nine queries selected with the Run, Reject and Restore bulk actions](docs/screenshots/walkthrough/07-run-all.png)

</details>

<details>
<summary><b>6. Triage by hit count</b></summary>

Each query now shows how much it found. This is where you decide what deserves
attention: go down the list and pick which results to look at.

![Hit counts per query: 50,000+, 94, 365, 313 and 15,910](docs/screenshots/walkthrough/08-hit-counts.png)

A green badge means the full result set was stored. An amber warning badge
(`50,000+ HITS`, `15,910 HITS`) means the search matched more than was stored,
so that query is too broad to read as it stands and "no finding" from it would
not be a real negative. Small, specific result sets are usually the best place
to start.

</details>

<details>
<summary><b>7. Read the results</b></summary>

Open a query and click **Open Results**. Each result set opens in its own tab
below the query list, in the same normalized columns as the timeline, with
filtering and **Facets** for a quick breakdown of the values.

"Remote terminal access involving scranton" came back with only six hits, and
they are interesting ones: RemoteInteractive logons for `pbeesly` from
`172.18.39.2`.

![Results tab for the remote terminal access query, six hits, all unrated](docs/screenshots/walkthrough/09-results-tab.png)

Every row has an **Evaluation** dropdown. You can rate rows yourself, or let
the AI do the first pass.

</details>

<details>
<summary><b>8. Have the AI review line by line</b></summary>

**AI-review every line** sends each stored hit to the model and gives it a
verdict: **Relevant New Finding**, **Relevant Similar Finding** or
**Irrelevant**. The verdicts are suggestions in the same dropdown, so you can
overrule any of them.

![The same results after AI review, rows marked Relevant New Finding, with Add all relevant to timeline](docs/screenshots/walkthrough/10-ai-verdicts.png)

When you are happy with the verdicts, **Add all relevant to timeline** promotes
those rows. Evidence only ever reaches the timeline through a step like this
one. Query results never land there on their own.

It works the same way on bigger sets. Here it is going through 87 PowerShell
network connections, and the timeline on the left is filling up as findings are
added:

![AI review in progress on 87 hits of PowerShell network activity](docs/screenshots/walkthrough/11-ai-review-running.png)

A word on cost: line-by-line review reads every hit, so token usage scales with
the size of the result set. It is great on 6 hits or 87. Think before pointing
it at 15,000.

</details>

<details>
<summary><b>9. Investigate again, with more to go on</b></summary>

The timeline has gone from 1 event to 44, and each row records the query it
came from (source `QUERY` rather than `PASTED`). The count on **Investigate**
has gone from 24 to 532, because every new event raises angles of its own.

![Timeline with 44 events from query results, Investigate showing 532 uncovered angles](docs/screenshots/walkthrough/12-timeline-grown.png)

Click **Investigate** again and the next round of queries is built on what was
just found. The first round could only ask about the user and the host. This
round has the logon source address, so it proposes:

- Pivot on remote interactive source IP 172.18.39.2
- Trace all events involving 172.18.39.2
- Look for code injection activity on scranton

Every query explains itself. Open one and you get its objective, why it was
generated, its priority, the open question it answers and the entities it is
built on:

![Query detail for the pivot on source IP 172.18.39.2, with objective and why it was generated](docs/screenshots/walkthrough/13-pivot-query.png)

</details>

<details>
<summary><b>10. Keep going</b></summary>

That is the whole loop, and it repeats for as long as the evidence keeps
producing new leads: investigate, run, review, add to the timeline, investigate
again.

To move faster, select a batch of queries and use **Run + AI review**. For each
selected query it runs the search if it has no results yet, then has the AI
evaluate what came back. Tick **every hit** to also get a verdict on every
stored row instead of a sample. It works through the queries one at a time,
shows which one it is on, and can be stopped at any point.

![Run + AI review working through 20 selected queries, currently on 1 of 20](docs/screenshots/walkthrough/14-run-ai-review-bulk.png)

The same cost warning applies, more so with **every hit** ticked.

</details>

<details>
<summary><b>11. Optional: let it drive</b></summary>

Everything above is the default, manual mode: you approve, reject and run each
step. **Settings › Automation** lets you hand over as much of the loop as you
like.

![Automation settings, with every option off by default](docs/screenshots/walkthrough/15-automation-settings.png)

| Setting | What it does |
|---|---|
| Auto-generate queries for new events | Proposes queries as soon as events are added |
| Auto-run (execute) generated queries | Runs them without waiting for you |
| Auto-evaluate results | Has the AI evaluate each result set |
| Auto-enumerate | Accepts suggested pivots to widen the investigation |
| Max queries auto-run per pass (1–200) | Cap on searches per pass, default 25 |
| Max pivot generations to follow (0–5) | How many rounds deep it may go, default 2 |
| Run automatically whenever an event is added | Starts a pass on every new event |

Turn them all on and you have, in effect, YOLO mode: paste one event and the
pipeline generates, runs, evaluates and follows its own pivots, bounded only by
the two caps. All of it is off by default, and it is worth understanding the
manual loop before you switch it on. The caps are there to protect your SIEM
and your token budget, so raise them with care.

You can also trigger a single automated pass on demand from the arrow next to
**Investigate** (**Auto-run**), without changing any settings.

</details>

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
  [Quick start](#quick-start)). The download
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

Every edge of that graph is recorded as **provenance**: you can always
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

## AI providers

Set `AI_PROVIDER` in `backend/.env`:

| Value | What it is | Status |
|---|---|---|
| `heuristic` | Deterministic, rule-based engine. No key, works offline. The default. | What the test suite runs against |
| `openai` | OpenAI models with strict Structured Outputs. | Run end to end against a live key |
| `anthropic` | Claude, with validated structured output. | Unit tested; not yet run against a live key |
| `ollama` | Any local or self-hosted model behind an OpenAI-compatible endpoint (Ollama, LM Studio, vLLM, llama.cpp). | Works with whatever the model can manage |

Whichever you pick:

- The AI can only choose **intents from a fixed catalogue** and fill them with
  **entities taken from real events**. It never writes backend query syntax.
- Only **normalized fields** are sent to an LLM. The verbatim source event is
  never sent. With `heuristic`, or a local model on localhost, nothing leaves
  the machine at all.
- Every AI output is validated before use, and if an LLM call fails the engine
  falls back to the rule-based provider and says so in the UI.

Details, including exactly what is sent and how output is validated:
[`docs/AI_PROVIDERS.md`](docs/AI_PROVIDERS.md).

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
  (explicitly out of scope).
- **Heuristic provider is rule-based**, not an LLM. It is genuinely useful and
  deterministic, but an LLM provider produces richer reasoning. It exists so the
  product works with zero external dependencies and is fully testable.
- **One verified SIEM (Elastic).** Connectors for Splunk, Wazuh, CrowdStrike
  and SentinelOne are written but have not been tested against live systems.
- **"Go to Query"** (open in native SIEM UI) is deliberately not built.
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

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): directory layout, technology
  choices, the canonical event schema, query adapters and how to add a SIEM
  connector, and how query coverage works.
- [`docs/AI_PROVIDERS.md`](docs/AI_PROVIDERS.md): provider configuration,
  validation, what leaves the machine, and trust boundaries.
- [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md): running without Docker,
  environment variables, how the backend connects to Elastic, testing, and
  next steps.
- [`docs/INTENT_ROADMAP.md`](docs/INTENT_ROADMAP.md): the investigative-angle
  catalogue and where it is going.
- [`infrastructure/elastic/DATASET.md`](infrastructure/elastic/DATASET.md): the
  example dataset in full.

---

## License

Cursor for SOC is open source under the
[Apache License 2.0](LICENSE). You can use, modify, self-host and redistribute
it, commercially or otherwise.

Contributions are welcome under the same license; see
[CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately per
[SECURITY.md](SECURITY.md).

This is a defensive security tool intended for authorized use, security research,
and education.
