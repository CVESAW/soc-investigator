"""
Anthropic (Claude) AI provider.

Calls Claude through the official SDK with validated structured output
(`messages.parse` against a Pydantic schema), then validates again against the
shared app schemas before returning. The intent produced by the model is
constrained to the known template keys so the Elastic adapter can always
translate it -- the LLM proposes investigative *reasoning* and *entity
selection*, not free-form DSL.

On any failure (no key, API error, schema violation) it falls back to the
deterministic heuristic provider when AI_FALLBACK_TO_HEURISTIC is set, so the
product loop never breaks because of the LLM.
"""

from __future__ import annotations

import json
import logging

from ...config import settings
from ...schemas.ai import (DraftQueryOutput, EvaluationOutput,
                           QueryGenerationOutput, ResultReviewOutput)
from ..templates import PARAM_NAMES, TEMPLATE_INDEX, catalog_lines
from .heuristic import HeuristicProvider
from .provider import AIProvider, EvaluationContext, EventForAI

log = logging.getLogger("soc.ai.anthropic")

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
- Use ONLY the parameter names the catalog entry lists, spelled exactly, and \
supply every one whose value you know from the events (e.g. \
auth.logins_by_user needs {{"user": "<name>"}}).
- Give each query a clear title, an investigation objective, and a concrete \
reason explaining why it advances the investigation.
- Prefer high-signal pivots (external IPs, PowerShell, process ancestry, \
failed logons) over routine noise.
- time_range: use the event's own timestamp +/- 24h unless a tighter window is \
clearly better."""

_SYSTEM_EVALUATE = """You are a SOC analyst assistant evaluating the results of \
one investigation query. Be precise and evidence-driven. Assess relevance \
(high/medium/low) with a concrete explanation, extract key findings (users, \
hosts, IPs, processes, hashes, relationships), recommend the specific result \
records worth adding to the investigation timeline (by result_id, with a \
reason), and suggest actionable next pivots. Each pivot must name a logical \
intent from the catalog and the entity it targets, and explain WHY it is worth \
pursuing. Only use intent_key values from this catalog:

{catalog}

Each result carries already_on_timeline: whether that event is already \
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


class AnthropicProvider(AIProvider):
    name = "anthropic"

    def __init__(self):
        self._fallback = HeuristicProvider()
        self._client = None
        if settings.anthropic_api_key:
            try:
                import anthropic
                self._client = anthropic.Anthropic(
                    api_key=settings.anthropic_api_key)
            except Exception as exc:                      # noqa: BLE001
                log.warning("Anthropic SDK init failed: %s", exc)

    def describe(self) -> dict:
        return {"provider": self.name, "model": settings.anthropic_model,
                "live": self._client is not None}

    # ------------------------------------------------------------------

    def generate_queries(self, events: list[EventForAI], *, scope: str,
                         case_brief: str = "") -> QueryGenerationOutput:
        if self._client is None:
            return self._fell_back(_NO_CLIENT).generate_queries(events, scope=scope)
        try:
            payload = self._events_payload(events, scope)
            system = _SYSTEM_GENERATE.format(catalog=_catalog_text())
            user = (
                f"Scope: {scope} ('new' = only propose angles not yet covered; "
                f"'all' = reassess the whole timeline).\n\n"
                + _brief_block(case_brief)
                + f"Timeline events (JSON):\n{json.dumps(payload, indent=2)}\n\n"
                f"Propose investigation queries. Return between 1 and 12. Do "
                f"not propose anything the case brief lists as already run, "
                f"queued or dismissed.")
            result = self._client.messages.parse(
                model=settings.anthropic_model,
                max_tokens=8000,
                thinking={"type": "adaptive"},
                system=system,
                messages=[{"role": "user", "content": user}],
                output_format=QueryGenerationOutput,
            )
            output = result.parsed_output
            validated = self._filter_valid_queries(output)
            if not validated.queries:
                log.info("Anthropic returned no valid queries; using heuristic")
                return self._fell_back(_EMPTY).generate_queries(events, scope=scope)
            return validated
        except Exception as exc:                          # noqa: BLE001
            log.warning("Anthropic generate_queries failed: %s", exc)
            if settings.ai_fallback_to_heuristic:
                return self._fell_back(_why(exc)).generate_queries(events, scope=scope)
            raise

    def evaluate_results(self, ctx: EvaluationContext) -> EvaluationOutput:
        if self._client is None:
            return self._fell_back(_NO_CLIENT).evaluate_results(ctx)
        try:
            system = _SYSTEM_EVALUATE.format(catalog=_catalog_text())
            payload = {
                "query": {"title": ctx.query_title, "objective": ctx.query_objective,
                          "reason": ctx.query_reason, "intent": ctx.intent_key,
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
            user = (_brief_block(ctx.case_brief)
                    + f"Evaluate these query results:\n{json.dumps(payload, indent=2, default=str)}\n\n"
                    f"Only reference result_id values that appear above in "
                    f"recommended_evidence.")
            result = self._client.messages.parse(
                model=settings.anthropic_model,
                max_tokens=8000,
                thinking={"type": "adaptive"},
                system=system,
                messages=[{"role": "user", "content": user}],
                output_format=EvaluationOutput,
            )
            return self._filter_valid_evaluation(result.parsed_output, ctx)
        except Exception as exc:                          # noqa: BLE001
            log.warning("Anthropic evaluate_results failed: %s", exc)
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
            system = (
                "You are a SOC analyst reviewing query results line by line. For "
                "EVERY result_id provided, decide whether that row is relevant to "
                "the investigation objective and give a brief reason. Judge each "
                "row independently; return a verdict for every result_id, none "
                "omitted. Only reference result_id values from the input.")
            user = (f"Objective and rows:\n{json.dumps(payload, indent=2, default=str)}")
            result = self._client.messages.parse(
                model=settings.anthropic_model, max_tokens=8000,
                system=system, messages=[{"role": "user", "content": user}],
                output_format=ResultReviewOutput)
            return self._merge_review(result.parsed_output, ctx)
        except Exception as exc:                          # noqa: BLE001
            log.warning("Anthropic review_results failed: %s", exc)
            if settings.ai_fallback_to_heuristic:
                return self._fell_back(_why(exc)).review_results(ctx)
            raise

    def _merge_review(self, output: ResultReviewOutput, ctx) -> ResultReviewOutput:
        """Keep only valid ids; fill any row the model skipped from the
        deterministic scorer so every line ends up judged."""
        valid = {r.result_id for r in ctx.results}
        seen = {v.result_id: v for v in output.verdicts if v.result_id in valid}
        merged = list(seen.values())
        missing = [r for r in ctx.results if r.result_id not in seen]
        if missing:
            from types import SimpleNamespace
            fb = self._fallback.review_results(
                SimpleNamespace(results=missing))
            merged.extend(fb.verdicts)
        return ResultReviewOutput(verdicts=merged)

    def draft_query(self, title, entities):
        if self._client is None:
            return self._fell_back(_NO_CLIENT).draft_query(title, entities)
        try:
            ents = [{"kind": e.kind, "value": e.value} for e in entities[:50]]
            user = (f"Title: {title}\n\nKnown investigation entities:\n"
                    f"{json.dumps(ents, indent=2)}")
            result = self._client.messages.parse(
                model=settings.anthropic_model,
                max_tokens=1000,
                system=_SYSTEM_DRAFT,
                messages=[{"role": "user", "content": user}],
                output_format=DraftQueryOutput,
            )
            query = result.parsed_output.query.strip()
            if query:
                return query
            raise RuntimeError("empty draft")
        except Exception as exc:                          # noqa: BLE001
            log.warning("Anthropic draft_query failed: %s", exc)
            if settings.ai_fallback_to_heuristic:
                return self._fell_back(_why(exc)).draft_query(title, entities)
            raise

    # ------------------------------------------------------------------

    def _events_payload(self, events: list[EventForAI], scope: str) -> list[dict]:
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

    def _valid_intent(self, intent) -> bool:
        """Known intent, and every param it carries is one the intent declares
        (a value under an unread name would silently change the query)."""
        if intent.intent_key not in TEMPLATE_INDEX:
            return False
        allowed = PARAM_NAMES.get(intent.intent_key, ())
        intent.params = {k: v for k, v in intent.params.items() if k in allowed}
        return bool(intent.params) or not allowed

    def _filter_valid_queries(self, output: QueryGenerationOutput
                              ) -> QueryGenerationOutput:
        kept = [q for q in output.queries if self._valid_intent(q.intent)]
        return QueryGenerationOutput(queries=kept)

    def _filter_valid_evaluation(self, output: EvaluationOutput,
                                 ctx: EvaluationContext) -> EvaluationOutput:
        valid_ids = {r.result_id for r in ctx.results}
        output.recommended_evidence = [
            r for r in output.recommended_evidence if r.result_id in valid_ids]
        output.suggested_pivots = [
            p for p in output.suggested_pivots if self._valid_intent(p.intent)]
        return output
