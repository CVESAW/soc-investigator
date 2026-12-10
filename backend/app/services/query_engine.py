"""
Query lifecycle: generate -> execute -> evaluate -> pivot (Parts 2, 3, 4, 5).

Kept separate from event/timeline handling in engine.py to keep modules small.
These functions are the only place InvestigationQuery / QueryExecution /
Evaluation / SuggestedPivot rows are created, and they enforce the deliberate
separation of Generate, Execute and Evaluate as distinct explicit actions.
"""

from __future__ import annotations

import inspect
import json
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import (EventCoverage, Evaluation, InvestigationQuery,
                     QueryExecution, QueryResult, QuerySourceEvent,
                     SuggestedPivot, TimelineEvent)
from ..schemas.ai import GeneratedQueryPlan, PivotSuggestion
from ..schemas.intents import QueryIntent, TimeWindow
from . import casework, connections, provenance, queue, templates
from .adapters import AdapterError
from .ai import EvaluationContext, EventForAI, ResultForAI, get_provider
from .engine import EngineError, _canonical_from_event, get_investigation


def _inv_adapter(db: Session, inv_id: str):
    """(connection, adapter) for an investigation's configured data source."""
    inv = get_investigation(db, inv_id)
    return connections.adapter_for_investigation(db, inv)


# ---------------------------------------------------------------------------
# generation (Part 2)
# ---------------------------------------------------------------------------

def generate_queries(db: Session, inv_id: str, scope: str) -> list[InvestigationQuery]:
    """
    scope='new'  -> only intents with an uncovered coverage row (no query yet).
    scope='all'  -> reassess every event, all applicable intents.
    """
    if scope not in ("new", "all"):
        raise EngineError("scope must be 'new' or 'all'.")
    get_investigation(db, inv_id)

    events = (db.query(TimelineEvent)
              .filter(TimelineEvent.investigation_id == inv_id)
              .order_by(TimelineEvent.timestamp)
              .all())
    if not events:
        return []

    # Build the AI input: each event plus the set of intents still uncovered.
    ai_events: list[EventForAI] = []
    uncovered_by_event: dict[str, set[str]] = {}
    for event in events:
        rows = (db.query(EventCoverage)
                .filter(EventCoverage.event_id == event.id).all())
        uncovered = {r.intent_key for r in rows if r.query_id is None}
        uncovered_by_event[event.id] = uncovered
        if scope == "new" and not uncovered:
            continue
        ai_events.append(EventForAI(
            id=event.id,
            event=_canonical_from_event(event),
            uncovered_intents=sorted(uncovered),
        ))

    if not ai_events:
        return []

    case = casework.case_context(db, inv_id)
    provider = get_provider()
    provider.clear_fallback()
    output = provider.generate_queries(ai_events, scope=scope,
                                       case_brief=case.text)
    generated_by = _provider_label(provider)

    # Questions the analyst rejected (a query) or dismissed (a pivot) are not
    # re-proposed by generation.
    refused = case.dismissed_fingerprints | {
        q.fingerprint for q in db.query(InvestigationQuery).filter(
            InvestigationQuery.investigation_id == inv_id,
            InvestigationQuery.status == "rejected",
            InvestigationQuery.fingerprint.isnot(None))}

    _conn, adapter = _inv_adapter(db, inv_id)
    created: list[InvestigationQuery] = []
    for plan in output.queries:
        query = _persist_generated_query(db, inv_id, plan, scope, generated_by,
                                         uncovered_by_event, adapter, refused)
        if query is not None:
            created.append(query)
    queue.prioritize(db, inv_id, created)
    db.commit()
    return created


def _provider_label(provider) -> str:
    """Provider name, marked when the rule engine answered for an LLM."""
    reason = provider.take_fallback()
    if reason and provider.name != "heuristic":
        return f"heuristic (fallback from {provider.name})"
    return provider.name


def _persist_generated_query(db: Session, inv_id: str, plan: GeneratedQueryPlan,
                             scope: str, generated_by: str,
                             uncovered_by_event: dict[str, set[str]],
                             adapter, refused: set[str] | None = None
                             ) -> InvestigationQuery | None:
    # Placeholder or malformed parameters never reach the SIEM.
    if templates.invalid_params(plan.intent.params):
        return None
    source_ids = [i for i in plan.source_event_ids
                  if (ev := db.get(TimelineEvent, i)) is not None
                  and ev.investigation_id == inv_id]
    fp = queue.fingerprint(plan.intent.intent_key, plan.intent.params)
    if refused and fp in refused:
        for event_id in source_ids:          # covered: the analyst said no
            _mark_covered(db, event_id, plan.intent.intent_key, None)
        return None

    # Same question already asked (or queued) over this window: fold this
    # generation into it instead of creating a duplicate query.
    existing = queue.find_duplicate(db, inv_id, fp, plan.intent.time_range.gte,
                                    plan.intent.time_range.lte)
    if existing is not None:
        existing.duplicate_count = (existing.duplicate_count or 0) + 1
        if queue.widen_window(existing, plan.intent.time_range.gte,
                              plan.intent.time_range.lte):
            _retranslate(existing, adapter)
        for event_id in source_ids:
            if not db.query(QuerySourceEvent).filter(
                    QuerySourceEvent.query_id == existing.id,
                    QuerySourceEvent.event_id == event_id).first():
                db.add(QuerySourceEvent(query_id=existing.id, event_id=event_id))
            _mark_covered(db, event_id, plan.intent.intent_key, existing.id)
        db.flush()
        return None

    # Translate the intent now so the read-only backend query is available and
    # any unsupported intent is rejected before we persist a broken query. An
    # intent this connector's platform cannot express is dropped here.
    try:
        translated = adapter.translate(plan.intent)
    except AdapterError:
        return None

    anchor = None
    if source_ids:
        anchor = _aware(db.get(TimelineEvent, source_ids[0]).timestamp)

    query = InvestigationQuery(
        investigation_id=inv_id,
        title=plan.title, objective=plan.objective, reason=plan.reason,
        generation_scope=scope, generated_by=generated_by,
        intent_key=plan.intent.intent_key,
        intent_params=dict(plan.intent.params),
        time_range_start=plan.intent.time_range.gte,
        time_range_end=plan.intent.time_range.lte,
        data_source=adapter.platform,
        query_language=translated.query_language,
        query_body=translated.body,
        entities=[e.model_dump() for e in plan.entities],
        status="ready",
        fingerprint=fp,
        question_key=queue.question_for(plan.intent.intent_key),
        anchor_at=anchor,
    )
    db.add(query)
    db.flush()

    # Link source events + advance coverage + provenance.
    for event_id in source_ids:
        db.add(QuerySourceEvent(query_id=query.id, event_id=event_id))
        provenance.record(db, inv_id, "event", event_id, "generated",
                          "query", query.id)
        _mark_covered(db, event_id, plan.intent.intent_key, query.id)
    return query


def _retranslate(query: InvestigationQuery, adapter) -> None:
    intent = QueryIntent(
        intent_key=query.intent_key, params=query.intent_params,
        time_range=TimeWindow(gte=_aware(query.time_range_start),
                              lte=_aware(query.time_range_end)),
        limit=settings.max_results_per_execution)
    try:
        query.query_body = adapter.translate(intent).body
    except AdapterError:
        pass


def _mark_covered(db: Session, event_id: str, intent_key: str,
                  query_id: str | None) -> None:
    row = db.execute(
        select(EventCoverage).where(EventCoverage.event_id == event_id,
                                    EventCoverage.intent_key == intent_key)
    ).scalar_one_or_none()
    if row is None:
        # Intent that the template library did not seed (e.g. AI proposed an
        # angle for an event it does not natively apply to). Record it so the
        # event is not re-generated for the same intent next time.
        row = EventCoverage(event_id=event_id, intent_key=intent_key)
        db.add(row)
    if row.query_id is None:
        # a refused angle is covered without a query (sentinel "-")
        row.query_id = query_id or "-"


# ---------------------------------------------------------------------------
# analyst-authored queries + approve/reject lifecycle
# ---------------------------------------------------------------------------

def create_manual_query(db: Session, inv_id: str, *, title: str,
                        query_text: str, start: datetime, end: datetime
                        ) -> InvestigationQuery:
    """Persist a plaintext (Lucene query string) query written by the analyst.
    Never executes it -- execution stays a separate explicit action."""
    if end <= start:
        raise EngineError("The time range end must be after its start.")
    _conn, adapter = _inv_adapter(db, inv_id)

    intent = QueryIntent(
        intent_key="custom.query_string",
        params={"query": query_text},
        time_range=TimeWindow(gte=_aware(start), lte=_aware(end)),
        limit=settings.max_results_per_execution,
    )
    try:
        translated = adapter.translate(intent)
    except AdapterError as exc:
        raise EngineError(
            f"This connector ({adapter.platform}) cannot run free-text custom "
            f"queries: {exc}")

    query = InvestigationQuery(
        investigation_id=inv_id,
        title=title.strip() or query_text.strip()[:120],
        objective="Analyst-authored query.",
        reason="Written manually by the analyst.",
        generation_scope="manual",
        generated_by="analyst",
        intent_key=intent.intent_key,
        intent_params=dict(intent.params),
        time_range_start=intent.time_range.gte,
        time_range_end=intent.time_range.lte,
        data_source=adapter.platform,
        query_language=translated.query_language,
        query_body=translated.body,
        entities=[],
        status="ready",
        fingerprint=queue.fingerprint(intent.intent_key, intent.params),
        anchor_at=intent.time_range.gte + (intent.time_range.lte -
                                           intent.time_range.gte) / 2,
    )
    db.add(query)
    db.flush()
    queue.prioritize(db, inv_id, [query])
    db.commit()
    return query


def reject_query(db: Session, query_id: str) -> InvestigationQuery:
    query = db.get(InvestigationQuery, query_id)
    if query is None:
        raise EngineError(f"Query {query_id} not found.")
    if query.status == "running":
        raise EngineError("A running query cannot be rejected.")
    query.status = "rejected"
    db.commit()
    return query


def restore_query(db: Session, query_id: str) -> InvestigationQuery:
    query = db.get(InvestigationQuery, query_id)
    if query is None:
        raise EngineError(f"Query {query_id} not found.")
    if query.status != "rejected":
        return query
    query.status = _status_from_history(query)
    db.commit()
    return query


def _status_from_history(query: InvestigationQuery) -> str:
    executions = sorted(query.executions, key=lambda e: e.started_at.replace(tzinfo=None))
    if not executions:
        return "ready"
    last = executions[-1]
    if last.status == "failed":
        return "failed"
    if last.status == "complete":
        return "evaluated" if last.evaluation is not None else "evaluation_pending"
    return "ready"


# ---------------------------------------------------------------------------
# execution (Part 3) -- only ever run when explicitly invoked
# ---------------------------------------------------------------------------

def execute_query(db: Session, query_id: str) -> QueryExecution:
    query = db.get(InvestigationQuery, query_id)
    if query is None:
        raise EngineError(f"Query {query_id} not found.")
    if query.status == "rejected":
        raise EngineError("This query was rejected. Restore it before running.")

    anchor = _aware(query.anchor_at) if query.anchor_at else None
    execution = QueryExecution(query_id=query.id, status="running",
                               anchor_at=anchor)
    db.add(execution)
    query.status = "running"
    db.flush()
    provenance.record(db, query.investigation_id, "query", query.id,
                      "executed", "execution", execution.id)

    intent = QueryIntent(
        intent_key=query.intent_key,
        params=query.intent_params,
        time_range=TimeWindow(gte=_aware(query.time_range_start),
                              lte=_aware(query.time_range_end)),
        limit=settings.max_results_per_execution,
    )
    try:
        _conn, adapter = _inv_adapter(db, query.investigation_id)
        translated = adapter.translate(intent)
        execution.executed_query = translated.body
        kwargs = {"max_results": settings.max_results_per_execution}
        if "anchor" in inspect.signature(adapter.execute).parameters:
            kwargs["anchor"] = anchor            # adapters predating anchors
        result = adapter.execute(translated, **kwargs)
    except AdapterError as exc:
        execution.status = "failed"
        execution.completeness = "failed"
        execution.error = str(exc)
        execution.finished_at = _now()
        query.status = "failed"
        db.commit()
        return execution

    times = []
    for i, record in enumerate(result.records):
        times.append(record.event.timestamp)
        db.add(QueryResult(
            execution_id=execution.id,
            seq=i,
            source_ref=record.source_ref,
            timestamp=record.event.timestamp,
            summary=_result_summary(record.event),
            raw_content=record.raw_content,
            canonical=record.event.model_dump(mode="json",
                                              exclude={"raw_content"}),
        ))
    if times:
        execution.window_start, execution.window_end = min(times), max(times)
    execution.facets = result.facets

    execution.status = "complete"
    execution.finished_at = _now()
    execution.took_ms = result.took_ms
    execution.total_hits = result.total_hits
    execution.total_is_exact = result.total_is_exact
    execution.stored_results = len(result.records)
    execution.partial = result.partial
    execution.completeness = _completeness(result.total_hits, len(result.records),
                                           result.partial, result.total_is_exact)
    if result.warnings:
        execution.error = " ".join(result.warnings)[:2000]
    query.status = "evaluation_pending"

    # mark coverage rows executed for this query's intent
    _advance_coverage_executed(db, query)
    db.commit()
    return execution


def _completeness(total: int | None, stored: int, partial: bool,
                  exact: bool = True) -> str:
    if partial:
        return "partial"
    if not total:
        return "empty"
    if stored < total or not exact:
        return "truncated"
    return "complete"


def completeness_note(e: QueryExecution) -> str:
    """Analyst-facing sentence saying how much of the answer we hold."""
    c = e.completeness or ("failed" if e.status == "failed" else None)
    total = e.total_hits or 0
    plus = "" if e.total_is_exact else "+"
    if e.status == "running":
        return "Running."
    if c == "failed":
        return ("The search FAILED - this is not a negative result. "
                f"{(e.error or '').strip()}").strip()
    if c == "partial":
        return ("The search was PARTIAL (backend timeout or shard failure): "
                f"{e.stored_results} row(s) stored of {total:,}{plus} hits. "
                "Missing rows are not evidence of absence.")
    if c == "empty":
        return "0 hits on a complete search of the window - a real negative."
    if c == "truncated":
        where = ("nearest the triggering event" if e.anchor_at
                 else "earliest in the window")
        span = ""
        if e.window_start and e.window_end:
            span = (f" ({_aware(e.window_start):%Y-%m-%d %H:%M:%S} - "
                    f"{_aware(e.window_end):%H:%M:%S}Z)")
        return (f"TRUNCATED: holding {e.stored_results:,} of {total:,}{plus} "
                f"hits, the ones {where}{span}. Facet counts cover all hits; "
                "narrow the query to see the rest.")
    if c == "complete":
        return f"Complete: all {total:,} hit(s) stored."
    return f"{total:,}{plus} hit(s); {e.stored_results:,} stored."


def _advance_coverage_executed(db: Session, query: InvestigationQuery) -> None:
    source_ids = [se.event_id for se in
                  db.query(QuerySourceEvent).filter(
                      QuerySourceEvent.query_id == query.id).all()]
    for event_id in source_ids:
        row = db.execute(
            select(EventCoverage).where(
                EventCoverage.event_id == event_id,
                EventCoverage.intent_key == query.intent_key)
        ).scalar_one_or_none()
        if row:
            row.executed = True


# ---------------------------------------------------------------------------
# evaluation (Part 4) -- separate explicit action
# ---------------------------------------------------------------------------

def evaluate_execution(db: Session, execution_id: str) -> Evaluation:
    execution = db.get(QueryExecution, execution_id)
    if execution is None:
        raise EngineError(f"Execution {execution_id} not found.")
    if execution.status != "complete":
        raise EngineError("Only completed executions can be evaluated.")
    query = db.get(InvestigationQuery, execution.query_id)

    if execution.evaluation is not None:
        return execution.evaluation

    results = (db.query(QueryResult)
               .filter(QueryResult.execution_id == execution.id)
               .order_by(QueryResult.seq)
               .limit(settings.ai_max_results_in_context)
               .all())
    # Which of these results are already represented on the main timeline --
    # either promoted from this execution earlier, or the same underlying
    # source document as an event promoted from another query.
    timeline_refs = {
        ref for (ref,) in db.query(TimelineEvent.original_event_reference)
        .filter(TimelineEvent.investigation_id == query.investigation_id,
                TimelineEvent.original_event_reference.isnot(None)).all()}
    on_timeline = {r.id for r in results
                   if r.added_event_id or (r.source_ref and r.source_ref in timeline_refs)}

    case = casework.case_context(db, query.investigation_id)
    ctx = EvaluationContext(
        query_title=query.title,
        query_objective=query.objective,
        query_reason=query.reason,
        intent_key=query.intent_key,
        intent_params=query.intent_params,
        total_hits=execution.total_hits or 0,
        total_is_exact=execution.total_is_exact,
        returned=execution.stored_results,
        results=[ResultForAI(result_id=r.id, summary=r.summary,
                             raw_excerpt=r.raw_content[:2000]) for r in results],
        on_timeline_result_ids=on_timeline,
        case_brief=case.text,
        anchor=_query_anchor(query),
        completeness=execution.completeness or "complete",
        completeness_note=completeness_note(execution),
    )

    provider = get_provider()
    provider.clear_fallback()
    output = provider.evaluate_results(ctx)
    fallback = provider.take_fallback() if provider.name != "heuristic" else None

    evaluation = Evaluation(
        execution_id=execution.id,
        evaluated_by=(f"heuristic (fallback from {provider.name})"
                      if fallback else provider.name),
        via="heuristic" if fallback else provider.name,
        fallback_reason=fallback,
        summary=output.summary,
        relevance=output.relevance,
        relevance_explanation=output.relevance_explanation,
        key_findings=[f.model_dump() for f in output.key_findings],
        recommended_evidence=[r.model_dump() for r in output.recommended_evidence],
    )
    db.add(evaluation)
    db.flush()
    provenance.record(db, query.investigation_id, "execution", execution.id,
                      "evaluated", "evaluation", evaluation.id)

    # persist suggested pivots (Part 4) -- only grounded, novel ones
    known = _known_values(db, query, results)
    seen: set[str] = set()
    for pv in output.suggested_pivots:
        if not _pivot_admissible(db, query, pv, known, case, seen):
            continue
        pivot_row = _persist_pivot(db, evaluation, pv)
        provenance.record(db, query.investigation_id, "evaluation",
                          evaluation.id, "suggested", "pivot", pivot_row.id)

    # Per-row verdicts over ALL stored results (not just the AI-context sample):
    # the evaluator's recommendations decide the sampled rows; the rest are
    # scored deterministically, so every line in the results table is classified.
    _classify_all_results(db, execution, query.investigation_id,
                          {r.result_id for r in output.recommended_evidence},
                          timeline_refs)

    execution.query.status = "evaluated"
    _advance_coverage_evaluated(db, query)
    db.commit()
    return evaluation


def _classify_all_results(db: Session, execution: QueryExecution, inv_id: str,
                          recommended_ids: set[str], timeline_refs: set[str]
                          ) -> None:
    from .ai.heuristic import classify_result
    all_results = (db.query(QueryResult)
                   .filter(QueryResult.execution_id == execution.id).all())
    for r in all_results:
        on_tl = bool(r.added_event_id) or (r.source_ref and r.source_ref in timeline_refs)
        r.verdict = classify_result(r.summary or {},
                                    recommended=r.id in recommended_ids,
                                    on_timeline=bool(on_tl))


def ai_review_all_results(db: Session, execution_id: str) -> dict:
    """Have the AI provider judge EVERY stored result row for relevance, in
    batches, surpassing the summary-evaluation context sample. The engine then
    assigns each row a verdict: irrelevant if the model deems it not relevant,
    else 'relevant_new' (relevant and not on the timeline) or 'relevant'
    (relevant but already represented -- a similar finding)."""
    execution = db.get(QueryExecution, execution_id)
    if execution is None:
        raise EngineError(f"Execution {execution_id} not found.")
    if execution.status != "complete":
        raise EngineError("Only completed executions can be reviewed.")
    query = db.get(InvestigationQuery, execution.query_id)

    results = (db.query(QueryResult)
               .filter(QueryResult.execution_id == execution.id)
               .order_by(QueryResult.seq).all())
    if not results:
        return {"reviewed": 0, "relevant_new": 0, "relevant": 0,
                "irrelevant": 0, "provider": get_provider().name}

    timeline_refs = {
        ref for (ref,) in db.query(TimelineEvent.original_event_reference)
        .filter(TimelineEvent.investigation_id == query.investigation_id,
                TimelineEvent.original_event_reference.isnot(None)).all()}

    provider = get_provider()
    batch = max(1, settings.ai_max_results_in_context)
    counts = {"relevant_new": 0, "relevant": 0, "irrelevant": 0}

    for start in range(0, len(results), batch):
        chunk = results[start:start + batch]
        ctx = EvaluationContext(
            query_title=query.title, query_objective=query.objective,
            query_reason=query.reason, intent_key=query.intent_key,
            intent_params=query.intent_params,
            total_hits=execution.total_hits or 0,
            total_is_exact=execution.total_is_exact,
            returned=execution.stored_results,
            results=[ResultForAI(result_id=r.id, summary=r.summary,
                                 raw_excerpt=r.raw_content[:2000]) for r in chunk],
        )
        review = provider.review_results(ctx)
        relevant_ids = {v.result_id for v in review.verdicts if v.relevant}
        for r in chunk:
            on_tl = bool(r.added_event_id) or (r.source_ref and r.source_ref in timeline_refs)
            if r.id not in relevant_ids:
                r.verdict = "irrelevant"
            else:
                r.verdict = "relevant" if on_tl else "relevant_new"
            counts[r.verdict] += 1
        # Commit per batch so SQLite's write lock is not held across the next
        # model call: a long review must not lock out other writes.
        db.commit()

    return {"reviewed": len(results), "provider": provider.name, **counts}


def run_and_review(db: Session, query_id: str, *, every_line: bool = True) -> dict:
    """The queue's bulk "Run + AI review" for one query: run it only if it has
    no completed result yet, AI-evaluate that result (summary, findings,
    pivots, per-row verdicts) unless it already has an evaluation, then --
    when every_line is set -- have the AI judge every stored row.

    Results already held are never re-run. The per-line review goes last
    because evaluation re-scores every row and would otherwise overwrite the
    AI's line verdicts."""
    query = db.get(InvestigationQuery, query_id)
    if query is None:
        raise EngineError(f"Query {query_id} not found.")
    if query.status == "rejected":
        raise EngineError("This query was rejected. Restore it before running.")
    if query.status == "running":
        raise EngineError("This query is already running.")

    out: dict = {"ran": False, "evaluated": False, "reviewed": 0}
    execution = max(query.executions, default=None,
                    key=lambda e: e.started_at.replace(tzinfo=None))
    if execution is None or execution.status != "complete":
        execution = execute_query(db, query.id)
        out["ran"] = True
    out["execution_id"] = execution.id
    if execution.status != "complete":
        out["error"] = f"Execution failed: {execution.error or 'unknown error'}"
        return out

    if execution.evaluation is None:
        evaluate_execution(db, execution.id)
        out["evaluated"] = True
    if every_line:
        out["reviewed"] = ai_review_all_results(db, execution.id)["reviewed"]

    tally = dict(db.query(QueryResult.verdict, func.count(QueryResult.id))
                 .filter(QueryResult.execution_id == execution.id)
                 .group_by(QueryResult.verdict).all())
    for verdict in ("relevant_new", "relevant", "irrelevant"):
        out[verdict] = tally.get(verdict, 0)
    return out


def _query_anchor(query: InvestigationQuery) -> datetime | None:
    if query.anchor_at:
        return _aware(query.anchor_at)
    if query.time_range_start and query.time_range_end:
        s, e = _aware(query.time_range_start), _aware(query.time_range_end)
        return s + (e - s) / 2
    return None


# parameters naming an entity that must be observed somewhere in the case
_GROUNDED_PARAMS = ("user", "host", "ip", "hash", "domain", "process", "logon_id")


def _known_values(db: Session, query: InvestigationQuery,
                  results: list[QueryResult]) -> set[str]:
    """Every value a pivot may legitimately name: the evaluated rows, the
    query's own parameters, and entities already in the investigation."""
    from ..models import Entity
    known: set[str] = set()
    for r in results:
        for v in (r.summary or {}).values():
            if isinstance(v, str):
                known.add(v.lower())
        known.add((r.raw_content or "")[:20000].lower())
    for v in (query.intent_params or {}).values():
        if isinstance(v, str):
            known.add(v.lower())
    for (v,) in db.query(Entity.value).filter(
            Entity.investigation_id == query.investigation_id):
        known.add(v.lower())
    return known


def _pivot_admissible(db: Session, query: InvestigationQuery,
                      pv: PivotSuggestion, known: set[str],
                      case, seen: set[str]) -> bool:
    params = pv.intent.params
    if templates.invalid_params(params):
        return False
    for name in _GROUNDED_PARAMS:
        v = params.get(name)
        if v is None:
            continue
        needle = str(v).lower()
        if needle not in known and not any(needle in k for k in known
                                           if len(k) > len(needle)):
            return False                  # names something never observed
    fp = queue.fingerprint(pv.intent.intent_key, params)
    if fp in seen or fp in case.dismissed_fingerprints:
        return False
    seen.add(fp)
    if queue.find_duplicate(db, query.investigation_id, fp,
                            pv.intent.time_range.gte,
                            pv.intent.time_range.lte) is not None:
        return False                      # that question is already queued/run
    return True


def _persist_pivot(db: Session, evaluation: Evaluation, pv: PivotSuggestion
                   ) -> SuggestedPivot:
    row = SuggestedPivot(
        evaluation_id=evaluation.id,
        label=pv.label, reason=pv.reason,
        intent_key=pv.intent.intent_key,
        intent_params=dict(pv.intent.params),
        entities=[e.model_dump() for e in pv.entities],
        time_range_start=pv.intent.time_range.gte,
        time_range_end=pv.intent.time_range.lte,
        status="suggested",
    )
    db.add(row)
    db.flush()
    return row


def _advance_coverage_evaluated(db: Session, query: InvestigationQuery) -> None:
    for se in db.query(QuerySourceEvent).filter(
            QuerySourceEvent.query_id == query.id).all():
        row = db.execute(
            select(EventCoverage).where(
                EventCoverage.event_id == se.event_id,
                EventCoverage.intent_key == query.intent_key)
        ).scalar_one_or_none()
        if row:
            row.evaluated = True


# ---------------------------------------------------------------------------
# pivots (Part 4/5) -- accepting a pivot creates a query, never executes
# ---------------------------------------------------------------------------

def accept_pivot(db: Session, pivot_id: str) -> InvestigationQuery:
    pivot = db.get(SuggestedPivot, pivot_id)
    if pivot is None:
        raise EngineError(f"Pivot {pivot_id} not found.")
    evaluation = db.get(Evaluation, pivot.evaluation_id)
    execution = db.get(QueryExecution, evaluation.execution_id)
    source_query = db.get(InvestigationQuery, execution.query_id)
    inv_id = source_query.investigation_id

    if pivot.accepted_query_id:
        existing = db.get(InvestigationQuery, pivot.accepted_query_id)
        if existing:
            return existing

    fp = queue.fingerprint(pivot.intent_key, pivot.intent_params or {})
    duplicate = queue.find_duplicate(db, inv_id, fp, pivot.time_range_start,
                                     pivot.time_range_end)
    if duplicate is not None:
        # the question is already in the queue: point the pivot at it
        pivot.status = "accepted"
        pivot.accepted_query_id = duplicate.id
        duplicate.duplicate_count = (duplicate.duplicate_count or 0) + 1
        provenance.record(db, inv_id, "pivot", pivot.id, "accepted", "query",
                          duplicate.id)
        db.commit()
        return duplicate

    intent = QueryIntent(
        intent_key=pivot.intent_key,
        params=pivot.intent_params,
        time_range=TimeWindow(gte=_aware(pivot.time_range_start),
                              lte=_aware(pivot.time_range_end)),
        limit=settings.max_results_per_execution,
    )
    _conn, adapter = _inv_adapter(db, inv_id)
    try:
        translated = adapter.translate(intent)
    except AdapterError as exc:
        raise EngineError(f"Cannot build a query for this pivot: {exc}")

    query = InvestigationQuery(
        investigation_id=inv_id,
        title=pivot.label.replace("Investigate: ", "").strip() or pivot.label,
        objective=f"Pivot from evaluation of '{source_query.title}'. {pivot.reason}",
        reason=pivot.reason,
        generation_scope="pivot",
        generated_by=evaluation.evaluated_by,
        intent_key=pivot.intent_key,
        intent_params=dict(pivot.intent_params),
        time_range_start=intent.time_range.gte,
        time_range_end=intent.time_range.lte,
        data_source=adapter.platform,
        query_language=translated.query_language,
        query_body=translated.body,
        entities=pivot.entities,
        status="ready",                       # ready, NOT running -- no auto-exec
        source_pivot_id=pivot.id,
        fingerprint=fp,
        question_key=queue.question_for(pivot.intent_key),
        anchor_at=_query_anchor(source_query),
    )
    db.add(query)
    db.flush()
    queue.prioritize(db, inv_id, [query])

    pivot.status = "accepted"
    pivot.accepted_query_id = query.id
    provenance.record(db, inv_id, "pivot", pivot.id, "accepted", "query", query.id)
    # carry the source query's source events forward for provenance continuity
    for se in db.query(QuerySourceEvent).filter(
            QuerySourceEvent.query_id == source_query.id).all():
        db.add(QuerySourceEvent(query_id=query.id, event_id=se.event_id))
    db.commit()
    return query


def dismiss_pivot(db: Session, pivot_id: str) -> None:
    pivot = db.get(SuggestedPivot, pivot_id)
    if pivot is None:
        raise EngineError(f"Pivot {pivot_id} not found.")
    pivot.status = "dismissed"
    db.commit()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _result_summary(event) -> dict:
    """Compact, indexable preview fields stored per result row (Part 8)."""
    return {k: v for k, v in {
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
        "host": event.host,
        "user": event.user,
        "event_type": event.event_type,
        "event_action": event.event_action,
        "activity": event.activity,
        "process": event.process,
        "process_command_line": event.process_command_line,
        "parent_process": event.parent_process,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "destination_port": event.destination_port,
        "file_name": event.file_name,
        "file_hash_sha256": event.file_hash.sha256 if event.file_hash else None,
        "outcome": event.outcome,
        "source_system": event.source_system,
        "dns_question": event.network.dns_question if event.network else None,
        "logon_type": event.logon_type,
        "logon_id": event.logon_id,
        "target_process": event.target_process,
        "granted_access": event.granted_access,
        "registry_path": event.registry_path,
        "registry_value": (event.registry_value or "")[:300] or None,
        "service_name": event.service_name,
        "task_name": event.task_name,
        "pipe_name": event.pipe_name,
        "script_excerpt": (event.script_block_text or "")[:400] or None,
    }.items() if v is not None}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime:
    if dt is None:
        return _now()
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
