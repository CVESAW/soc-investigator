# Walkthrough: from one suspicious PowerShell event to a 44-event timeline

This is a real investigation, start to finish, on the bundled APT29 dataset
(~197k events, loaded by `infrastructure/elastic`). It starts the way most
hunts start, with a broad search in the SIEM, and shows where SOC Investigator
takes over.

Nothing here is specific to PowerShell or to this dataset. Any event you can
copy out of your SIEM as JSON is a valid starting point.

## 1. Find a starting point in the SIEM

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

![Kibana Discover showing 38 hits of hidden, encoded PowerShell](screenshots/walkthrough/01-kibana-hunt.png)

## 2. Copy the raw event

Open one of the hits, switch the document flyout to the **JSON** tab and use
**Copy to clipboard**. You want the whole document, not a few columns.

![Kibana document flyout on the JSON tab with Copy to clipboard](screenshots/walkthrough/02-kibana-copy-json.png)

## 3. Paste it into SOC Investigator

Create an investigation, click **Paste Event** and paste the JSON exactly as it
came out of Kibana. There is nothing to clean up first. The tool accepts ECS,
raw Windows event log JSON, or anything generic, and works out the fields
itself.

![Paste raw security event dialog with the copied JSON](screenshots/walkthrough/03-paste-event.png)

Click **Normalize & add to timeline**. The event is mapped onto the canonical
schema (time, type, activity, user, host, IPs, process, command line) and
becomes the first row of the timeline. The original document is kept verbatim
as Raw Content and is never modified.

![Timeline with the single pasted PowerShell event for user pbeesly on host scranton](screenshots/walkthrough/04-timeline-first-event.png)

## 4. Investigate

With one event on the timeline, the **Investigate** button lights up. The
number next to it (24 here) is how many investigative angles the timeline
raises that no query has covered yet.

![Investigate button with its tooltip: generate queries for investigative angles not yet covered by the timeline](screenshots/walkthrough/05-investigate-button.png)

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

![Nine suggested queries, all in the ready state](screenshots/walkthrough/06-suggested-queries.png)

These are proposals. Nothing has touched the SIEM yet. The AI picks intents
from a fixed catalogue and fills them with entities taken from your events; it
never writes raw query syntax, and every query is bounded by a time range, a
size cap and a timeout.

## 5. Run the queries

You can run queries one at a time, or tick the header checkbox and run the lot.
Here I select all nine and click **Run**. **Reject** drops any you don't want.

![All nine queries selected with the Run, Reject and Restore bulk actions](screenshots/walkthrough/07-run-all.png)

## 6. Triage by hit count

Each query now shows how much it found. This is where you decide what deserves
attention: go down the list and pick which results to look at.

![Hit counts per query: 50,000+, 94, 365, 313 and 15,910](screenshots/walkthrough/08-hit-counts.png)

A green badge means the full result set was stored. An amber warning badge
(`50,000+ HITS`, `15,910 HITS`) means the search matched more than was stored,
so that query is too broad to read as it stands and "no finding" from it would
not be a real negative. Small, specific result sets are usually the best place
to start.

## 7. Read the results

Open a query and click **Open Results**. Each result set opens in its own tab
below the query list, in the same normalized columns as the timeline, with
filtering and **Facets** for a quick breakdown of the values.

"Remote terminal access involving scranton" came back with only six hits, and
they are interesting ones: RemoteInteractive logons for `pbeesly` from
`172.18.39.2`.

![Results tab for the remote terminal access query, six hits, all unrated](screenshots/walkthrough/09-results-tab.png)

Every row has an **Evaluation** dropdown. You can rate rows yourself, or let
the AI do the first pass.

## 8. Have the AI review line by line

**AI-review every line** sends each stored hit to the model and gives it a
verdict: **Relevant New Finding**, **Relevant Similar Finding** or
**Irrelevant**. The verdicts are suggestions in the same dropdown, so you can
overrule any of them.

![The same results after AI review, rows marked Relevant New Finding, with Add all relevant to timeline](screenshots/walkthrough/10-ai-verdicts.png)

When you are happy with the verdicts, **Add all relevant to timeline** promotes
those rows. Evidence only ever reaches the timeline through a step like this
one. Query results never land there on their own.

It works the same way on bigger sets. Here it is going through 87 PowerShell
network connections, and the timeline on the left is filling up as findings are
added:

![AI review in progress on 87 hits of PowerShell network activity](screenshots/walkthrough/11-ai-review-running.png)

A word on cost: line-by-line review reads every hit, so token usage scales with
the size of the result set. It is great on 6 hits or 87. Think before pointing
it at 15,000.

## 9. Investigate again, with more to go on

The timeline has gone from 1 event to 44, and each row records the query it
came from (source `QUERY` rather than `PASTED`). The count on **Investigate**
has gone from 24 to 532, because every new event raises angles of its own.

![Timeline with 44 events from query results, Investigate showing 532 uncovered angles](screenshots/walkthrough/12-timeline-grown.png)

Click **Investigate** again and the next round of queries is built on what was
just found. The first round could only ask about the user and the host. This
round has the logon source address, so it proposes:

- Pivot on remote interactive source IP 172.18.39.2
- Trace all events involving 172.18.39.2
- Look for code injection activity on scranton

Every query explains itself. Open one and you get its objective, why it was
generated, its priority, the open question it answers and the entities it is
built on:

![Query detail for the pivot on source IP 172.18.39.2, with objective and why it was generated](screenshots/walkthrough/13-pivot-query.png)

## 10. Keep going

That is the whole loop, and it repeats for as long as the evidence keeps
producing new leads: investigate, run, review, add to the timeline, investigate
again.

To move faster, select a batch of queries and use **Run + AI review**. For each
selected query it runs the search if it has no results yet, then has the AI
evaluate what came back. Tick **every hit** to also get a verdict on every
stored row instead of a sample. It works through the queries one at a time,
shows which one it is on, and can be stopped at any point.

![Run + AI review working through 20 selected queries, currently on 1 of 20](screenshots/walkthrough/14-run-ai-review-bulk.png)

The same cost warning applies, more so with **every hit** ticked.

## 11. Optional: let it drive

Everything above is the default, manual mode: you approve, reject and run each
step. **Settings › Automation** lets you hand over as much of the loop as you
like.

![Automation settings, with every option off by default](screenshots/walkthrough/15-automation-settings.png)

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
