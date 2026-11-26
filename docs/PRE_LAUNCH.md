# Pre-launch checklist — before making the repo public

Grounded in the current tree. Ordered by priority: **Blocking** (do before the
repo is public), **Should** (strongly recommended for a credible public repo),
**Nice to have** (polish that drives adoption).

## Blocking — do before flipping to public

- [ ] **Scan the full git history for secrets.** Working tree is clean, but run
      a scanner over every commit before publishing: `gitleaks detect` (or
      trufflehog). Cheap insurance against anything in history.
- [ ] **Rotate any real credentials** ever placed in `backend/.env` or
      `infrastructure/elastic/.env`. Treat them as burned once anything derived
      is public.
- [ ] **State prominently that the backend has NO authentication.** It is a
      localhost, single-user tool that holds SIEM/EDR credentials and can issue
      requests to any connector URL you configure (an intentional SSRF surface).
      Add a clear "do not expose this to a network / the internet" warning to the
      README and SECURITY.md. This is the most important thing to say for a
      security tool of this shape.
- [ ] **Update the README to match reality.** It currently describes an
      Elastic-only, three-provider, fully-manual tool. Add: multi-connector
      support (with the verified-vs-provisional disclaimer), local models, the
      automation pipeline, per-row evaluation verdicts + AI line review, exports,
      and the settings page. Remove the ~81 `Part N` internal-spec references
      (they read as leftover coursework/spec cruft).
- [ ] **Update `backend/.env.example`** to document the new settings
      (`OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `OLLAMA_API_KEY`, the `AUTO_*` flags)
      and note that data connectors are now managed in the Settings UI / DB, not
      via env.
- [ ] **Confirm and document the dataset license.** The APT29 evaluation data is
      downloaded by the loader (not committed). State its source and MITRE
      Engenuity redistribution terms in `DATASET.md` so users know what they are
      fetching.

## Should — for a credible, contributable public repo

- [ ] **Add CI (GitHub Actions).** Backend `pytest` on the stub path (no live
      Elastic needed) + frontend `npm run build`, on every PR. Expected by
      contributors and pairs with the CLA flow.
- [ ] **Add automated tests for the new features.** The automation orchestrator,
      verdict classification, the AI line-review batching + fallback, and the
      local-provider fallback are currently only manually verified — no committed
      tests guard them. This is the biggest quality gap.
- [ ] **Cross-platform setup docs.** `start.bat`/`stop.bat` are Windows-only; the
      stack itself is cross-platform. Add documented manual run steps (or a
      Makefile / npm scripts) for macOS/Linux.
- [ ] **Run a security review** of the credential store (Fernet key handling),
      the connector SSRF surface, and the read-only-query / query-bound
      guarantees. (`/security-review` covers the working diff.)
- [ ] **State the verified-vs-provisional connector split in the README**, not
      just the UI: only Elasticsearch is execution-verified; Wazuh, Splunk,
      CrowdStrike and SentinelOne are configurable/translatable but unverified
      against live instances.
- [ ] **Add linting/formatting + pre-commit.** ruff (backend), eslint (frontend),
      so contributions land in a consistent style. Verify tsconfig strictness.

## Nice to have — polish that raises adoption

- [ ] **Screenshots / a short GIF in the README.** For a UI-heavy tool this
      materially drives stars and adoption.
- [ ] **`.github/` templates** — bug/feature issue templates and a PR template
      that points at the CLA.
- [ ] **`CHANGELOG.md` and a `v0.1.0` tag.**
- [ ] **Strip or rename the `Part N` comments in source** (81 across 23 files) —
      beyond the README, the inline comments also read as internal spec cruft.
- [ ] **AI-provider "test connection"** like the connectors have. `describe()`
      currently reports `live: true` for a local model even when the server is
      unreachable; a reachability probe would be clearer.
- [ ] **Dependency hygiene** — `pip-audit` / `npm audit`, and enable Dependabot.
- [ ] **Clarify the `ollama` provider naming** — it is generic (any
      OpenAI-compatible local server); either document that clearly or rename the
      key to `local` / `openai_compatible`.

---

# Feature roadmap — post-review proposals

These are **not launch blockers** — they are the forward roadmap from a full
feature review. Effort is rough (S = days, M = a week-ish, L = multi-week).
"Tier" marks the natural open-core split: **OSS** = core/framework, **Comm** =
enterprise/paid edition. A few marked ⭐ would be strong pre-launch
differentiators if you want more than a v0.1.

## A. Analyst workflow & case management

- [~] **Case workflow: status, severity, disposition, assignee** *(S, OSS)* —
      DONE except assignee: open → contained → closed with a gated close,
      disposition, severity, confidence, root cause, malicious window,
      incident-question board, scope board and containment actions (Case
      tab). Still to do: an owner/assignee field (needs multi-user, see E).
- [ ] **Bulk / file event ingestion** *(S, OSS)* — paste is one event at a time.
      Accept a JSON array, NDJSON, CSV, or an uploaded export so an analyst can
      seed a whole incident at once. The normalizer already handles the shapes.
- [ ] **Start an investigation from a SIEM alert** *(M, OSS)* ⭐ — pull alerts/
      detections from the connector (or accept a webhook) and open a
      pre-populated investigation. Closes the loop so the tool isn't paste-only
      and becomes part of the alert pipeline.
- [ ] **AI case narrative** *(S, OSS)* ⭐ — the written report is deterministic
      today; add an AI-generated incident narrative synthesized from the curated
      timeline (what happened, in order, with the evidence). Uses the existing
      provider abstraction, so it works with the local model too.

## B. Investigation depth & visualization

- [ ] **Entity relationship graph** *(M, OSS)* ⭐ — a visual node-link graph over
      the entity + provenance data already captured (users/hosts/IPs/hashes as
      nodes, events/relationships as edges). Link analysis is the one view a
      timeline table can't give, and the data model already supports it.
- [ ] **Entity-centric view** *(S, OSS)* — click an entity to see all its
      activity across the investigation with one-click pivots. The entity table
      exists; this is mostly UI.
- [ ] **Process-tree & session view** *(M, OSS)* — reconstruct process ancestry
      and group events by logon session (capture `session_id` in the canonical
      schema, as noted in the intent roadmap). Turns several time-window
      approximations into exact joins.
- [ ] **MITRE ATT&CK technique tagging + Navigator layer export** *(M, OSS)* ⭐ —
      tag events/findings/intents with ATT&CK technique IDs and export an ATT&CK
      Navigator JSON layer of the incident. Pairs naturally with the D3FEND
      grounding and is a recognizable SOC deliverable.

## C. Detection & enrichment

- [ ] **Threat-intel enrichment provider** *(M, OSS core + Comm feeds)* ⭐ —
      reputation/enrichment for IoCs (hashes, IPs, domains) via a provider
      abstraction mirroring the AI provider: pluggable backends (VirusTotal,
      AbuseIPDB, GreyNoise, MISP). Enrich entities inline and in exports.
- [ ] **Aggregation intents** *(L, OSS)* — partly addressed: every Elastic
      execution now returns facet counts over ALL hits (Σ Facets in the
      results tab). Still to do — the "Tier B" from `INTENT_ROADMAP.md`:
      top-talkers, first-seen, beaconing regularity, auth thresholds. Needs a
      second `TranslatedQuery` shape (aggregation spec + tabular rendering); one
      architecture change unlocks a whole class of hunts.
- [ ] **IoC watchlist + cross-investigation search** *(M, OSS)* — search an
      indicator across every investigation and maintain a watchlist that flags
      recurrence. Turns single cases into an accumulating knowledge base.
- [ ] **Scheduled / recurring queries + result diffing** *(M, Comm)* — run a
      query on a schedule (monitoring mode) and diff each run against the last to
      surface only what's new.

## D. Output & sharing

- [ ] **STIX 2.1 / MISP IoC export + PDF report** *(S–M, OSS)* — machine-readable
      indicator sharing beyond the Markdown IoC list, plus a polished PDF for
      stakeholders.
- [ ] **Portable investigation bundle (import/export)** *(S, OSS)* — export a
      whole investigation (events, queries, results, provenance) as a JSON bundle
      for backup, sharing, or moving between instances.

## E. Platform & enterprise (the commercial edition)

- [ ] **AuthN/AuthZ, multi-user, shared investigations, assignment** *(L, Comm)* —
      the tool has no authentication today (see Blocking #3). Real accounts,
      RBAC, shared/assigned cases, and per-user activity are the core of the paid
      edition and the biggest single commercial lever.
- [ ] **Audit log** *(M, Comm)* — immutable record of who ran what, changed
      verdicts, promoted evidence, edited connectors. Expected in regulated SOCs.
- [ ] **Notifications** *(S, Comm)* — Slack/email/webhook on high-relevance
      findings or automation completion, so hands-off runs surface results
      without someone watching the screen.

### Suggested near-term sequence
If picking a few before/just-after launch: **AI case narrative** and **case
workflow** (small, high daily value), then **entity relationship graph** and
**ATT&CK tagging** (differentiators), then **threat-intel enrichment** (the
provider abstraction is already the right shape for it).
