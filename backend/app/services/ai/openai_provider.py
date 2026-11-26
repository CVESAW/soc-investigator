"""
OpenAI AI provider.

Calls an OpenAI model through the official SDK's Responses API with *strict*
Structured Outputs (`responses.parse` against a Pydantic schema), then converts
and re-validates against the shared app schemas before anything is returned to
the engine. As with the Anthropic provider, the model proposes investigative
*reasoning* and *entity selection* only: it picks a logical intent from a fixed
catalog, never backend query syntax, so the adapter can always translate it and
the analyst always sees a read-only query.

Two things are deliberately different from the Anthropic provider:

  * Wire schemas. OpenAI strict Structured Outputs does not support free-form
    objects (`QueryIntent.params` is a dict) nor most JSON-Schema constraints
    (`min_length`, ...). Sending the app schemas directly is rejected by the
    API. So the model fills in a flat, strict-safe "wire" schema below, and we
    convert it into the real app schema -- which re-applies every constraint.
    A wire item that will not convert is dropped, not repaired.

  * Time ranges are strings on the wire and parsed here; if a model emits an
    unusable window we substitute a window anchored on the analyst's own data
    rather than discarding the query.

Data minimisation (Part 19): only NORMALIZED fields are sent -- never
`raw_content`, never `raw_excerpt`, never a whole source document.

On any failure (no key, API error, refusal, schema violation) it falls back to
the deterministic heuristic provider when AI_FALLBACK_TO_HEURISTIC is set, so
the product loop never breaks because of the LLM.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from ...config import settings
from ...schemas.ai import (EntityRef, EvaluationOutput, GeneratedQueryPlan,
                           KeyFinding, PivotSuggestion, QueryGenerationOutput,
                           RecommendedEvidence, ResultReview, ResultReviewOutput)
from ...schemas.intents import QueryIntent, TimeWindow
from ..templates import PARAM_NAMES, TEMPLATE_INDEX, catalog_lines
from .heuristic import HeuristicProvider
from .provider import AIProvider, EvaluationContext, EventForAI

log = logging.getLogger("soc.ai.openai")

# Models that accept the `reasoning` parameter on the Responses API.
_REASONING_PREFIXES = ("gpt-5", "o1", "o3", "o4")


# ---------------------------------------------------------------------------
# Wire schemas -- strict Structured Outputs compatible.
# No defaults, no constraints, no free-form dicts. These exist ONLY to get data
# out of the model; the app schemas remain the contract.
# ---------------------------------------------------------------------------

class _WireParam(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    value: str


class _WireTimeRange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    gte: str      # ISO-8601, e.g. "2020-05-01T06:00:00Z"
    lte: str


class _WireIntent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent_key: str
    params: list[_WireParam]
    time_range: _WireTimeRange
    limit: int


class _WireEntity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["user", "host", "ip", "hash", "process", "domain"]
    value: str


class _WireQueryPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str
    objective: str
    reason: str
    intent: _WireIntent
    entities: list[_WireEntity]
    source_event_ids: list[str]


class _WireQueryGeneration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    queries: list[_WireQueryPlan]


class _WireKeyFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["event", "user", "host", "process", "ip", "file",
                  "hash", "domain", "relationship", "pattern"]
    value: str
    detail: str


class _WireRecommendedEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    result_id: str
    reason: str


class _WirePivot(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str
    reason: str
    intent: _WireIntent
    entities: list[_WireEntity]


class _WireDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str


class _WireReviewItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    result_id: str
    relevant: bool
    reason: str


class _WireReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdicts: list[_WireReviewItem]


class _WireEvaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str
    relevance: Literal["high", "medium", "low"]
    relevance_explanation: str
    key_findings: list[_WireKeyFinding]
    recommended_evidence: list[_WireRecommendedEvidence]
    suggested_pivots: list[_WirePivot]


# ---------------------------------------------------------------------------
# prompts
# ---------------------------------------------------------------------------

_SYSTEM_GENERATE = """You are an investigation-planning assistant for a SOC \
analyst tool. You propose read-only SIEM queries that help a human analyst \
investigate security events. You never execute anything; the analyst reviews \
and runs each query manually.

You express each query as a logical INTENT chosen from a fixed catalog, plus \
the entities it targets. You do NOT write backend query syntax -- an adapter \
translates the intent. Only use intent_key values from this catalog:

{catalog}

Rules:
- Every query must target a real entity taken from the provided events (a user, \
host, ip, hash, process, or domain). Do not invent entities.
- params is a list of name/value pairs. Use ONLY the parameter names the \
catalog entry lists, spelled exactly, and supply every one of them whose value \
you know from the events (e.g. auth.logins_by_user needs [{{"name": "user", \
"value": "<name>"}}]). Parameters under any other name are discarded, which \
can make the query unusable.
- Give each query a clear title, an investigation objective, and a concrete \
reason explaining why it advances the investigation.
- Prefer high-signal pivots (external IPs, PowerShell, process ancestry, \
failed logons) over routine noise.
- time_range.gte / time_range.lte are ISO-8601 timestamps: use the event's own \
timestamp +/- 24h unless a tighter window is clearly better.
- limit is the maximum number of records to return; 100 is a sensible default.
- source_event_ids lists the event_id values this query was derived from.
- Return between 1 and 12 queries, most valuable first."""

_SYSTEM_EVALUATE = """You are a SOC analyst assistant evaluating the results of \
one investigation query. Be precise and evidence-driven. Assess relevance \
(high/medium/low) with a concrete explanation, extract key findings (users, \
hosts, IPs, processes, hashes, relationships), recommend the specific result \
records worth adding to the investigation timeline (by result_id, with a \
reason), and suggest actionable next pivots. Each pivot must name a logical \
intent from the catalog and the entity it targets, and explain WHY it is worth \
pursuing. Only use intent_key values from this catalog:

{catalog}

Rules:
- params is a list of name/value pairs. Use ONLY the parameter names the \
catalog entry lists, spelled exactly, and supply every one whose value you know.
- time_range.gte / time_range.lte are ISO-8601 timestamps around the activity \
you are pivoting from.
- Only reference result_id values that appear in the input.
- detail may be an empty string when a finding needs no elaboration.
- Each result carries already_on_timeline: whether that event is already \
represented on the investigation's main timeline. State explicitly in your \
summary whether this result set contains NEW findings or merely re-observes \
known evidence, weigh novelty in the relevance assessment, and do not \
recommend results that are already on the timeline.

You never execute queries or modify evidence; you advise the analyst."""

_SYSTEM_DRAFT = """You convert a SOC analyst's plain-English query title into \
ONE Lucene query string for Elasticsearch over ECS-normalized Windows \
telemetry (Sysmon, Security and PowerShell logs).

Useful fields: event.category (authentication|process|network|file|registry), \
event.action, event.type, event.outcome (success|failure), event.dataset, \
related.user, related.ip, related.hash, user.name, host.name, source.ip, \
destination.ip, destination.port, process.name, process.executable, \
process.command_line, process.parent.name, file.name, file.path, \
dns.question.name, winlog.event_id, winlog.logon.type, \
powershell.file.script_block_text.

Rules:
- Prefer the investigation's known entities when the title references them; \
do not invent entity values.
- A mandatory @timestamp bound is applied separately -- never add time clauses.
- Return a single line of valid Lucene query string syntax, nothing else."""


_NO_CLIENT = "LLM client not configured (missing API key or SDK)"
_EMPTY = "model returned no usable output"


def _why(exc: Exception) -> str:
    return f"{type(exc).__name__}: {exc}"


def _brief_block(brief: str) -> str:
    if not brief:
        return ""
    return (f"Case brief (what the analyst already knows, ran and dismissed):\n"
            f"{brief}\n\n")


def _catalog_text() -> str:
    return "\n".join(catalog_lines())


# ---------------------------------------------------------------------------
# provider
# ---------------------------------------------------------------------------

class OpenAIProvider(AIProvider):
    name = "openai"

    def __init__(self):
        self._fallback = HeuristicProvider()
        self._client = None
        if settings.openai_api_key:
            try:
                from openai import OpenAI
                kwargs: dict = {"api_key": settings.openai_api_key,
                                "timeout": settings.openai_timeout_seconds}
                if settings.openai_base_url:
                    kwargs["base_url"] = settings.openai_base_url
                self._client = OpenAI(**kwargs)
            except Exception as exc:                      # noqa: BLE001
                log.warning("OpenAI SDK init failed: %s", exc)

    def describe(self) -> dict:
        return {"provider": self.name, "model": settings.openai_model,
                "live": self._client is not None}

    # ------------------------------------------------------------------

    def generate_queries(self, events: list[EventForAI], *, scope: str,
                         case_brief: str = "") -> QueryGenerationOutput:
        if self._client is None:
            return self._fell_back(_NO_CLIENT).generate_queries(events, scope=scope)
        try:
            payload = self._events_payload(events, scope)
            user = (
                f"Scope: {scope} ('new' = only propose angles not yet covered; "
                f"'all' = reassess the whole timeline).\n\n"
                + _brief_block(case_brief)
                + f"Timeline events (JSON):\n{json.dumps(payload, indent=2)}\n\n"
                f"Propose investigation queries. Do not propose anything the "
                f"case brief lists as already run, queued or dismissed.")
            parsed = self._parse(
                instructions=_SYSTEM_GENERATE.format(catalog=_catalog_text()),
                user=user,
                schema=_WireQueryGeneration,
            )
            plans = self._to_query_plans(parsed, self._anchor_from_events(events),
                                         {e.id: e.event.timestamp for e in events})
            if not plans:
                log.info("OpenAI returned no usable queries; using heuristic")
                return self._fell_back(_EMPTY).generate_queries(events, scope=scope)
            return QueryGenerationOutput(queries=plans)
        except Exception as exc:                          # noqa: BLE001
            log.warning("OpenAI generate_queries failed: %s", exc)
            if settings.ai_fallback_to_heuristic:
                return self._fell_back(_why(exc)).generate_queries(events, scope=scope)
            raise

    def evaluate_results(self, ctx: EvaluationContext) -> EvaluationOutput:
        if self._client is None:
            return self._fell_back(_NO_CLIENT).evaluate_results(ctx)
        try:
            payload = {
                "query": {"title": ctx.query_title,
                          "objective": ctx.query_objective,
                          "reason": ctx.query_reason,
                          "intent": ctx.intent_key,
                          "params": ctx.intent_params},
                "total_hits": ctx.total_hits,
                "total_is_exact": ctx.total_is_exact,
                "returned": ctx.returned,
                "completeness": ctx.completeness,
                "completeness_note": ctx.completeness_note,
                "anchor_time": ctx.anchor.isoformat() if ctx.anchor else None,
                "results": [{"result_id": r.result_id, "fields": r.summary,
                             "already_on_timeline":
                                 r.result_id in ctx.on_timeline_result_ids}
                            for r in ctx.results[:settings.ai_max_results_in_context]],
            }
            user = (_brief_block(ctx.case_brief) + f"Evaluate these query results:\n"
                    f"{json.dumps(payload, indent=2, default=str)}\n\n"
                    f"Only reference result_id values that appear above in "
                    f"recommended_evidence.")
            parsed = self._parse(
                instructions=_SYSTEM_EVALUATE.format(catalog=_catalog_text()),
                user=user,
                schema=_WireEvaluation,
            )
            return self._to_evaluation(parsed, ctx)
        except Exception as exc:                          # noqa: BLE001
            log.warning("OpenAI evaluate_results failed: %s", exc)
            if settings.ai_fallback_to_heuristic:
                return self._fell_back(_why(exc)).evaluate_results(ctx)
            raise

    def review_results(self, ctx) -> ResultReviewOutput:
        if self._client is None:
            return self._fell_back(_NO_CLIENT).review_results(ctx)
        try:
            payload = {
                "objective": ctx.query_objective, "reason": ctx.query_reason,
                "intent": ctx.intent_key, "params": ctx.intent_params,
                "results": [{"result_id": r.result_id, "fields": r.summary}
                            for r in ctx.results]}
            instructions = (
                "You are a SOC analyst reviewing query results line by line. For "
                "EVERY result_id provided, decide whether that row is relevant to "
                "the investigation objective, with a brief reason. Judge each row "
                "independently and return a verdict for every result_id, none "
                "omitted. Only reference result_id values from the input.")
            user = f"Objective and rows:\n{json.dumps(payload, indent=2, default=str)}"
            parsed = self._parse(instructions=instructions, user=user,
                                 schema=_WireReview)
            return self._to_review(parsed, ctx)
        except Exception as exc:                          # noqa: BLE001
            log.warning("OpenAI review_results failed: %s", exc)
            if settings.ai_fallback_to_heuristic:
                return self._fell_back(_why(exc)).review_results(ctx)
            raise

    def _to_review(self, parsed: _WireReview, ctx) -> ResultReviewOutput:
        valid = {r.result_id for r in ctx.results}
        seen: dict = {}
        for v in parsed.verdicts:
            if v.result_id in valid and v.result_id not in seen:
                seen[v.result_id] = ResultReview(
                    result_id=v.result_id, relevant=bool(v.relevant),
                    reason=v.reason or "")
        merged = list(seen.values())
        missing = [r for r in ctx.results if r.result_id not in seen]
        if missing:
            from types import SimpleNamespace
            merged.extend(self._fallback.review_results(
                SimpleNamespace(results=missing)).verdicts)
        return ResultReviewOutput(verdicts=merged)

    def draft_query(self, title, entities):
        if self._client is None:
            return self._fell_back(_NO_CLIENT).draft_query(title, entities)
        try:
            ents = [{"kind": e.kind, "value": e.value} for e in entities[:50]]
            user = (f"Title: {title}\n\nKnown investigation entities:\n"
                    f"{json.dumps(ents, indent=2)}")
            parsed = self._parse(instructions=_SYSTEM_DRAFT, user=user,
                                 schema=_WireDraft)
            query = parsed.query.strip()
            if query:
                return query
            raise RuntimeError("empty draft")
        except Exception as exc:                          # noqa: BLE001
            log.warning("OpenAI draft_query failed: %s", exc)
            if settings.ai_fallback_to_heuristic:
                return self._fell_back(_why(exc)).draft_query(title, entities)
            raise

    # ------------------------------------------------------------------
    # SDK call
    # ------------------------------------------------------------------

    def _parse(self, *, instructions: str, user: str, schema: type[BaseModel]):
        kwargs: dict = {
            "model": settings.openai_model,
            "instructions": instructions,
            "input": user,
            "text_format": schema,
            "max_output_tokens": settings.openai_max_output_tokens,
        }
        effort = (settings.openai_reasoning_effort or "").strip().lower()
        if effort and settings.openai_model.startswith(_REASONING_PREFIXES):
            kwargs["reasoning"] = {"effort": effort}

        response = self._client.responses.parse(**kwargs)

        parsed = getattr(response, "output_parsed", None)
        if parsed is None:
            # refusal, truncation (max_output_tokens), or a content filter
            raise RuntimeError(
                f"OpenAI returned no parsed output (status="
                f"{getattr(response, 'status', 'unknown')}, "
                f"incomplete={getattr(response, 'incomplete_details', None)})")
        return parsed

    # ------------------------------------------------------------------
    # wire -> app schema conversion (each item validated; bad items dropped)
    # ------------------------------------------------------------------

    def _to_intent(self, wire: _WireIntent,
                   default_window: TimeWindow) -> QueryIntent | None:
        if wire.intent_key not in TEMPLATE_INDEX:
            return None
        # Only parameter names this intent actually declares survive: a value
        # filed under a name the adapter does not read would produce a query
        # that quietly means something else.
        allowed = PARAM_NAMES.get(wire.intent_key, ())
        params = {p.name.strip(): p.value for p in wire.params
                  if p.name and p.name.strip() in allowed and p.value != ""}
        if allowed and not params:
            return None
        window = _parse_window(wire.time_range)
        # A window that does not contain the activity being pivoted from is a
        # model error (e.g. anchored on today's date): use the event's window.
        anchor = default_window.gte + (default_window.lte - default_window.gte) / 2
        if window is None or not (window.gte <= anchor <= window.lte):
            window = default_window
        limit = wire.limit if 1 <= wire.limit <= settings.max_results_per_execution \
            else 100
        try:
            return QueryIntent(intent_key=wire.intent_key, params=params,
                               time_range=window, limit=limit)
        except ValidationError as exc:
            log.info("Dropped intent %s: %s", wire.intent_key, exc)
            return None

    def _to_query_plans(self, parsed: _WireQueryGeneration, anchor: datetime,
                        event_times: dict | None = None
                        ) -> list[GeneratedQueryPlan]:
        plans: list[GeneratedQueryPlan] = []
        for wq in parsed.queries:
            # window around the plan's own source event, when it names one
            src = next((event_times[i] for i in wq.source_event_ids
                        if event_times and i in event_times), None)
            intent = self._to_intent(wq.intent, _window_around(src or anchor))
            if intent is None:
                continue
            try:
                plans.append(GeneratedQueryPlan(
                    title=wq.title, objective=wq.objective, reason=wq.reason,
                    intent=intent,
                    entities=[EntityRef(kind=e.kind, value=e.value)
                              for e in wq.entities if e.value],
                    source_event_ids=[s for s in wq.source_event_ids if s],
                ))
            except ValidationError as exc:
                log.info("Dropped query plan %r: %s", wq.title, exc)
        return plans

    def _to_evaluation(self, parsed: _WireEvaluation,
                       ctx: EvaluationContext) -> EvaluationOutput:
        valid_ids = {r.result_id for r in ctx.results}
        default_window = _window_around(ctx.anchor or self._anchor_from_results(ctx))

        findings: list[KeyFinding] = []
        for f in parsed.key_findings:
            try:
                findings.append(KeyFinding(kind=f.kind, value=f.value,
                                           detail=f.detail))
            except ValidationError:
                continue

        evidence = [RecommendedEvidence(result_id=r.result_id, reason=r.reason)
                    for r in parsed.recommended_evidence
                    if r.result_id in valid_ids and r.reason]

        pivots: list[PivotSuggestion] = []
        for p in parsed.suggested_pivots:
            intent = self._to_intent(p.intent, default_window)
            if intent is None:
                continue
            try:
                pivots.append(PivotSuggestion(
                    label=p.label, reason=p.reason, intent=intent,
                    entities=[EntityRef(kind=e.kind, value=e.value)
                              for e in p.entities if e.value],
                ))
            except ValidationError as exc:
                log.info("Dropped pivot %r: %s", p.label, exc)

        return EvaluationOutput(
            summary=parsed.summary,
            relevance=parsed.relevance,
            relevance_explanation=parsed.relevance_explanation,
            key_findings=findings,
            recommended_evidence=evidence,
            suggested_pivots=pivots,
        )

    # ------------------------------------------------------------------
    # payloads / anchors
    # ------------------------------------------------------------------

    def _events_payload(self, events: list[EventForAI], scope: str) -> list[dict]:
        """Normalized fields only -- raw_content is never sent off-box."""
        out = []
        for item in events:
            e = item.event
            out.append({
                "event_id": item.id,
                "timestamp": e.timestamp.isoformat(),
                "event_type": e.event_type,
                "event_action": e.event_action,
                "activity": e.activity,
                "user": e.user,
                "host": e.host,
                "source_ip": e.source_ip,
                "destination_ip": e.destination_ip,
                "process": e.process,
                "process_command_line": e.process_command_line,
                "process_entity_id": e.process_entity_id,
                "parent_process": e.parent_process,
                "file_hash_sha256": e.file_hash.sha256 if e.file_hash else None,
                "outcome": e.outcome,
                "uncovered_intents": item.uncovered_intents if scope == "new" else None,
            })
        return out

    def _anchor_from_events(self, events: list[EventForAI]) -> datetime:
        for item in events:
            if item.event.timestamp:
                return item.event.timestamp
        return datetime.now(timezone.utc)

    def _anchor_from_results(self, ctx: EvaluationContext) -> datetime:
        for r in ctx.results:
            ts = r.summary.get("timestamp") if isinstance(r.summary, dict) else None
            if ts:
                try:
                    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                except ValueError:
                    continue
        return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _window_around(anchor: datetime) -> TimeWindow:
    delta = timedelta(hours=settings.default_pivot_window_hours)
    return TimeWindow(gte=anchor - delta, lte=anchor + delta)


def _parse_window(wire: _WireTimeRange) -> TimeWindow | None:
    try:
        gte = datetime.fromisoformat(wire.gte.replace("Z", "+00:00"))
        lte = datetime.fromisoformat(wire.lte.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    if lte <= gte:
        return None
    return TimeWindow(gte=gte, lte=lte)
