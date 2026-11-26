"""
Deterministic heuristic AI provider.

Produces valid queries, evaluations and pivots with no network call and no LLM.
It is the default provider and the one the tests run against, so the full
product loop is exercised deterministically. The Anthropic provider layers real
LLM reasoning on top of the same schemas.

Query generation is driven by the intent template library (services.templates).
Evaluation applies transparent rules over the normalized result summaries.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter

from ...schemas.ai import (EntityRef, EvaluationOutput, GeneratedQueryPlan,
                          KeyFinding, PivotSuggestion, QueryGenerationOutput,
                          RecommendedEvidence, ResultReview, ResultReviewOutput)
from ...schemas.canonical import CanonicalEvent
from ...schemas.intents import QueryIntent, TimeWindow
from .. import templates
from .provider import AIProvider, EvaluationContext, EventForAI, ResultForAI

def _is_external_ip(ip: str | None) -> bool:
    """Globally routable address. Private, loopback, link-local, multicast
    and reserved ranges are internal (string prefixes got 172.2x wrong)."""
    if not ip:
        return False
    try:
        return ipaddress.ip_address(str(ip).strip()).is_global
    except ValueError:
        return False


class HeuristicProvider(AIProvider):
    name = "heuristic"

    # ------------------------------------------------------------------
    # query generation
    # ------------------------------------------------------------------

    def generate_queries(self, events: list[EventForAI], *, scope: str,
                         case_brief: str = "") -> QueryGenerationOutput:
        plans: list[GeneratedQueryPlan] = []
        seen: set[tuple[str, str]] = set()   # (intent_key, sorted params) dedupe

        for item in events:
            event = item.event
            applicable = templates.applicable_templates(event)
            for template in applicable:
                # New Events: only intents not yet covered for this event.
                if scope == "new" and template.key not in item.uncovered_intents:
                    continue
                intent = templates.build_intent(template, event)
                params = template.params(event) or {}
                dedupe_key = (template.key,
                              ",".join(f"{k}={v}" for k, v in sorted(params.items())))
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)

                title, objective, reason = templates.render_texts(template, params)
                entities = [EntityRef(kind=k, value=str(params[_param_for_kind(k, params)]))
                            for k in template.entity_kinds
                            if _param_for_kind(k, params) in params]
                plans.append(GeneratedQueryPlan(
                    title=title,
                    objective=objective,
                    reason=reason,
                    intent=intent,
                    entities=_dedupe_entities(entities),
                    source_event_ids=[item.id],
                ))

        return QueryGenerationOutput(queries=plans)

    # ------------------------------------------------------------------
    # evaluation
    # ------------------------------------------------------------------

    def evaluate_results(self, ctx: EvaluationContext) -> EvaluationOutput:
        if ctx.total_hits == 0 and ctx.completeness in ("partial", "failed"):
            return EvaluationOutput(
                summary=(f"The query '{ctx.query_title}' returned nothing, but "
                         f"the search was {ctx.completeness}: this is NOT "
                         f"evidence that the activity did not happen."),
                relevance="low",
                relevance_explanation=(
                    ctx.completeness_note or "The backend did not complete the "
                    "search. Re-run it before drawing any conclusion."),
                key_findings=[KeyFinding(kind="pattern", value="incomplete search",
                                         detail=ctx.completeness_note)],
                recommended_evidence=[],
                suggested_pivots=[],
            )
        if ctx.total_hits == 0:
            return EvaluationOutput(
                summary=f"The query '{ctx.query_title}' returned no results.",
                relevance="low",
                relevance_explanation=(
                    "No events matched a complete search. Either the activity "
                    "did not occur in the searched window, or the entity is not "
                    "present in this data source. Consider widening the time "
                    "range."),
                key_findings=[],
                recommended_evidence=[],
                suggested_pivots=[],
            )

        events = [_reconstruct(r.summary) for r in ctx.results]
        users = Counter(e.get("user") for e in events if e.get("user"))
        hosts = Counter(e.get("host") for e in events if e.get("host"))
        ext_ips = Counter()
        actions = Counter(e.get("event_action") for e in events if e.get("event_action"))
        failures = sum(1 for e in events if e.get("outcome") == "failure")
        hashes = Counter()
        for e in events:
            for ip in (e.get("source_ip"), e.get("destination_ip")):
                if _is_external_ip(ip):
                    ext_ips[ip] += 1
            if e.get("file_hash_sha256"):
                hashes[e["file_hash_sha256"]] += 1

        # -- novelty vs the main timeline ---------------------------------
        known = sum(1 for r in ctx.results
                    if r.result_id in ctx.on_timeline_result_ids)
        new = len(ctx.results) - known

        # -- key findings -------------------------------------------------
        findings: list[KeyFinding] = []
        if known and not new:
            findings.append(KeyFinding(
                kind="pattern", value="no new information",
                detail=f"all {known} returned result(s) are already represented "
                       f"on the main timeline"))
        elif known:
            findings.append(KeyFinding(
                kind="pattern", value="new vs known",
                detail=f"{new} of {len(ctx.results)} returned result(s) are new; "
                       f"{known} are already represented on the main timeline"))
        elif ctx.results:
            findings.append(KeyFinding(
                kind="pattern", value="all new",
                detail=f"none of the {len(ctx.results)} returned result(s) are "
                       f"on the main timeline yet -- this is new information"))
        for user, n in users.most_common(4):
            findings.append(KeyFinding(kind="user", value=user,
                                       detail=f"appears in {n} of the returned events"))
        for host, n in hosts.most_common(4):
            findings.append(KeyFinding(kind="host", value=host,
                                       detail=f"{n} events"))
        for ip, n in ext_ips.most_common(3):
            findings.append(KeyFinding(kind="ip", value=ip,
                                       detail=f"external address in {n} events"))
        for h, n in hashes.most_common(2):
            findings.append(KeyFinding(kind="hash", value=h,
                                       detail=f"file hash seen {n} times"))
        if failures:
            findings.append(KeyFinding(
                kind="pattern", value=f"{failures} failed outcome(s)",
                detail="failure events are present in this result set"))
        top_actions = ", ".join(f"{a} ({n})" for a, n in actions.most_common(5))
        if top_actions:
            findings.append(KeyFinding(kind="pattern", value="event actions",
                                       detail=top_actions))

        # -- relevance ----------------------------------------------------
        relevance, explanation = self._assess_relevance(
            ctx, failures=failures, ext_ips=ext_ips, distinct_hosts=len(hosts),
            distinct_users=len(users))

        # -- recommended evidence ----------------------------------------
        recommended = self._recommend(ctx, events)

        # -- pivots -------------------------------------------------------
        pivots = self._pivots(ctx, users, hosts, ext_ips, hashes, events)

        summary = self._summary(ctx, users, hosts, ext_ips, failures)
        if ctx.completeness == "truncated":
            summary += f" {ctx.completeness_note}"
        elif ctx.completeness == "partial":
            summary += (" The search was partial (timeout or shard failure); "
                        "rows may be missing.")
        if ctx.results:
            if not new:
                summary += (" All returned results are already represented on "
                            "the main timeline; this query adds no new events.")
            elif known:
                summary += (f" {new} of the returned results are not yet on the "
                            f"main timeline ({known} already are).")
            else:
                summary += (" None of these results are on the main timeline "
                            "yet -- the set is entirely new information.")
        return EvaluationOutput(
            summary=summary,
            relevance=relevance,
            relevance_explanation=explanation,
            key_findings=findings[:12],
            recommended_evidence=recommended,
            suggested_pivots=pivots,
        )

    # ------------------------------------------------------------------

    def _summary(self, ctx, users, hosts, ext_ips, failures) -> str:
        total = f"{ctx.total_hits:,}" + ("" if ctx.total_is_exact else "+")
        parts = [f"The query returned {total} event(s)"]
        if len(users) == 1:
            parts.append(f"all attributed to {next(iter(users))}")
        elif users:
            parts.append(f"across {len(users)} users")
        if len(hosts) == 1:
            parts.append(f"on {next(iter(hosts))}")
        elif hosts:
            parts.append(f"spanning {len(hosts)} hosts")
        if ext_ips:
            parts.append(f"involving {len(ext_ips)} external IP address(es)")
        if failures:
            parts.append(f"including {failures} failed event(s)")
        return ", ".join(parts) + "."

    def _assess_relevance(self, ctx, *, failures, ext_ips, distinct_hosts,
                          distinct_users):
        # Strong signals of investigative value. An external address alone is
        # common (updates, telemetry): it needs a second signal to rate high.
        suspicious = sum(1 for r in ctx.results
                         if _suspicious_cmdline(r.summary or {}))
        if ext_ips and (failures or distinct_hosts > 1 or suspicious):
            return "high", (
                "External addresses combined with failures, encoded/download "
                "command lines, or spread across hosts is a strong indicator "
                "of malicious activity rather than benign administration.")
        if suspicious:
            return "high", (
                f"{suspicious} result(s) carry encoded, hidden or download-"
                "cradle command lines typical of attacker tooling.")
        if ext_ips:
            return "medium", (
                "Activity involves one or more globally routable addresses. "
                "On its own that is common (updates, telemetry); review the "
                "processes making the connections.")
        if failures >= 3:
            return "high", (
                f"{failures} failed events in this set suggest brute force, "
                "spraying, or repeated unauthorized attempts.")
        if ctx.intent_key.startswith("process.") and ctx.total_hits > 0:
            return "medium", (
                "Process activity related to the seed event. Review command "
                "lines and parentage for tooling consistent with the suspected "
                "technique.")
        if distinct_hosts > 2 or distinct_users > 3:
            return "medium", (
                "The activity spans several hosts or users, which may indicate "
                "lateral movement or a shared cause worth correlating.")
        return "low", (
            "The results are consistent with routine activity. No external "
            "addresses, failures, or unusual spread were detected, but review "
            "the events to confirm.")

    def _recommend(self, ctx, events) -> list[RecommendedEvidence]:
        """Recommend the most investigation-worthy individual result rows."""
        scored: list[tuple[float, str, str]] = []
        for r, e in zip(ctx.results, events):
            if r.result_id in ctx.on_timeline_result_ids:
                continue          # already curated evidence -- nothing to add
            score, reasons = _score_summary(e)
            if score >= 1:
                scored.append((score, r.result_id, "; ".join(reasons) or
                               "relevant to the investigation objective"))
        scored.sort(key=lambda x: -x[0])
        return [RecommendedEvidence(result_id=rid, reason=reason)
                for _, rid, reason in scored[:10]]

    def _pivots(self, ctx, users, hosts, ext_ips, hashes, events) -> list[PivotSuggestion]:
        """Suggest next investigative steps, each grounded in a template."""
        pivots: list[PivotSuggestion] = []
        # Windows centre on the event that motivated the query (not on the
        # first returned row) and use each angle's own template window.
        anchor = ctx.anchor or _anchor(events)
        emitted: set[tuple[str, str]] = {(ctx.intent_key,
                                          _param_sig(ctx.intent_params))}

        def add(template_key: str, params: dict, entities: list[EntityRef]):
            sig = (template_key, _param_sig(params))
            if sig in emitted:
                return
            emitted.add(sig)
            template = templates.TEMPLATE_INDEX.get(template_key)
            if not template:
                return
            window = TimeWindow(gte=anchor - template.window,
                                lte=anchor + template.window)
            title, objective, reason = templates.render_texts(template, params)
            pivots.append(PivotSuggestion(
                label=f"Investigate: {title}",
                reason=reason,
                intent=QueryIntent(intent_key=template_key, params=params,
                                   time_range=window, limit=template.limit),
                entities=_dedupe_entities(entities),
            ))

        # From a suspicious external IP -> who else it touched.
        for ip, _ in ext_ips.most_common(2):
            add("network.events_involving_ip", {"ip": ip},
                [EntityRef(kind="ip", value=ip)])
            add("auth.logins_from_source_ip", {"ip": ip},
                [EntityRef(kind="ip", value=ip)])

        # From an active user -> their logons elsewhere, PowerShell, processes,
        # session activity and file creations. The full set only for the top
        # user, so host/hash pivots are not starved by the overall cap.
        for i, (user, _) in enumerate(users.most_common(2)):
            if user.endswith("$") or user in ("system", "local service",
                                              "network service"):
                continue
            add("auth.logins_by_user", {"user": user},
                [EntityRef(kind="user", value=user)])
            add("auth.session_activity", {"user": user},
                [EntityRef(kind="user", value=user)])
            if i == 0:
                add("process.powershell_by_user", {"user": user},
                    [EntityRef(kind="user", value=user)])
                add("process.executions_by_user", {"user": user},
                    [EntityRef(kind="user", value=user)])
                add("file.created_by_user", {"user": user},
                    [EntityRef(kind="user", value=user)])

        # Accounts referenced inside command lines are implicated even when
        # they never authenticated in the collected evidence.
        mentioned: list[str] = []
        for e in events:
            for u in templates.users_in_commandline(
                    e.get("process_command_line"), exclude=e.get("user")):
                if u not in mentioned and u not in users:
                    mentioned.append(u)
        for user in mentioned[:2]:
            add("auth.logins_by_user", {"user": user},
                [EntityRef(kind="user", value=user)])

        # From a host -> everything on it, files dropped on it, and which
        # accounts are in credential-compromise scope there.
        for host, _ in hosts.most_common(2):
            add("host.activity_window", {"host": host},
                [EntityRef(kind="host", value=host)])
            add("auth.accounts_authenticated_to_host", {"host": host},
                [EntityRef(kind="host", value=host)])
            add("file.created_on_host", {"host": host},
                [EntityRef(kind="host", value=host)])

        # From a hash -> everywhere it appears.
        for h, _ in hashes.most_common(1):
            add("process.same_hash", {"hash": h, "hash_short": h[:12] + "…"},
                [EntityRef(kind="hash", value=h)])

        # From encoded PowerShell -> the same pattern across other users.
        for e in events:
            cmd = e.get("process_command_line") or ""
            if any(t in cmd.lower() for t in ("-enc", "downloadstring", "frombase64")):
                params = templates._cmdline_pattern_params(
                    CanonicalEvent(timestamp=anchor,
                                   process_command_line=cmd, raw_content="{}"))
                if params:
                    add("process.same_command_line_pattern", params, [])
                break

        return pivots[:12]

    # ------------------------------------------------------------------
    # per-line review (relevance judgement over every provided row)
    # ------------------------------------------------------------------

    def review_results(self, ctx) -> ResultReviewOutput:
        verdicts = []
        for r in ctx.results:
            score, reasons = _score_summary(r.summary or {})
            verdicts.append(ResultReview(
                result_id=r.result_id, relevant=score >= 1,
                reason="; ".join(reasons) or "no strong investigative signals"))
        return ResultReviewOutput(verdicts=verdicts)

    # ------------------------------------------------------------------
    # draft a Lucene query string from a plain-English title
    # ------------------------------------------------------------------

    _ENTITY_FIELDS = {"user": "related.user", "host": "host.name",
                      "ip": "related.ip", "hash": "related.hash",
                      "process": "process.name", "domain": "dns.question.name"}

    # keyword -> Lucene clause. First match per clause wins; clauses are ANDed.
    _KEYWORD_CLAUSES: list[tuple[tuple[str, ...], str]] = [
        (("login", "logon", "logins", "logons", "authentication", "auth",
          "sign-in", "signin"), "event.category:authentication"),
        (("powershell", "pwsh", "script block"),
         "(process.name:powershell.exe OR event.dataset:windows.powershell*)"),
        (("file created", "files created", "file creation", "dropped",
          "file write", "files written", "file activity"),
         "event.category:file"),
        (("process", "execution", "executed", "spawned", "launched"),
         "event.category:process"),
        (("network", "connection", "connections", "beacon", "c2"),
         "event.category:network"),
        (("dns", "lookup", "resolution"), "dns.question.name:*"),
        (("registry",), "event.category:registry"),
        (("rdp", "remote desktop"), "winlog.logon.type:RemoteInteractive"),
        (("failed", "failure", "failures"), "event.outcome:failure"),
        (("scheduled task", "schtasks"),
         "(process.name:schtasks.exe OR event.action:*scheduled*)"),
    ]

    _STOPWORDS = {"the", "and", "for", "from", "with", "that", "this", "onto",
                  "into", "other", "same", "all", "any", "events", "activity",
                  "around", "during", "query", "queries", "suspicious", "user",
                  "host", "account", "accounts"}

    def draft_query(self, title, entities):
        t = title.lower()
        clauses: list[str] = []

        # keyword-derived clauses
        for keywords, clause in self._KEYWORD_CLAUSES:
            if any(k in t for k in keywords) and clause not in clauses:
                clauses.append(clause)

        # known investigation entities mentioned in the title
        for ent in entities:
            value = (ent.value or "").strip()
            if value and value.lower() in t:
                field = self._ENTITY_FIELDS.get(ent.kind)
                if field:
                    clauses.append(f'{field}:"{value}"')

        if clauses:
            return " AND ".join(clauses)

        # fallback: full-text search over the title's distinctive words
        words = [w for w in re.findall(r"[\w][\w.\\-]{3,}", title)
                 if w.lower() not in self._STOPWORDS]
        return " AND ".join(f'"{w}"' for w in words[:6]) or f'"{title.strip()}"'


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _score_summary(e: dict) -> tuple[float, list[str]]:
    """Deterministic investigative-interest score for one result summary,
    with human-readable reasons. Shared by recommendation and per-row
    verdict classification."""
    score = 0.0
    reasons: list[str] = []
    if e.get("outcome") == "failure":
        score += 2
        reasons.append("failed outcome")
    if _is_external_ip(e.get("source_ip")) or _is_external_ip(e.get("destination_ip")):
        score += 3
        reasons.append("external IP address")
    cmd = (e.get("process_command_line") or "").lower()
    if any(tok in cmd for tok in ("-enc", "encodedcommand", "downloadstring",
                                  "frombase64", "invoke-expression", "iex",
                                  "-nop", "hidden")):
        score += 3
        reasons.append("suspicious command-line flags")
    if e.get("file_hash_sha256"):
        score += 1
        reasons.append("carries a file hash")
    if e.get("event_action") in ("logged-in", "process-created",
                                 "network-connection", "dns-query"):
        score += 0.5
    return score, reasons


def _suspicious_cmdline(e: dict) -> bool:
    cmd = (e.get("process_command_line") or "").lower()
    return any(tok in cmd for tok in ("-enc", "encodedcommand", "downloadstring",
                                      "frombase64", "invoke-expression", "-w hidden",
                                      "windowstyle hidden"))


def classify_result(summary: dict, *, recommended: bool, on_timeline: bool) -> str:
    """Verdict for a single result row: one of
    'relevant' | 'relevant_new' | 'irrelevant'.

    A row the evaluator flagged as evidence ('recommended') is relevant; any
    other row is scored deterministically. Either way, a relevant row that is
    not already represented on the main timeline is a NEW finding.
    """
    relevant = recommended or _score_summary(summary or {})[0] >= 1
    if not relevant:
        return "irrelevant"
    return "relevant" if on_timeline else "relevant_new"


def _param_for_kind(kind: str, params: dict) -> str:
    return {"user": "user", "host": "host", "ip": "ip", "hash": "hash",
            "process": "process", "domain": "domain"}.get(kind, kind)


def _dedupe_entities(entities: list[EntityRef]) -> list[EntityRef]:
    seen, out = set(), []
    for e in entities:
        key = (e.kind, e.value)
        if key not in seen and e.value and e.value != "?":
            seen.add(key)
            out.append(e)
    return out


def _param_sig(params: dict) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(params.items())
                    if k not in ("hash_short",))


def _reconstruct(summary: dict) -> dict:
    """The result summary IS the field dict we need; passthrough with defaults."""
    return summary or {}


def _anchor(events):
    from datetime import datetime, timezone
    for e in events:
        ts = e.get("timestamp")
        if ts:
            try:
                return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            except ValueError:
                pass
    return datetime.now(timezone.utc)
