"""ORM -> JSON serialization for API responses. Keeps routers thin."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import (ContainmentAction, EventCoverage, Evaluation,
                    Investigation, InvestigationQuery, InvestigationQuestion,
                    QueryExecution, QueryResult, SuggestedPivot, TimelineEvent)
from .services.engine import ARTIFACT_FIELDS


def _iso(dt):
    return dt.isoformat() if dt else None


def investigation(inv: Investigation, *, counts: dict | None = None) -> dict:
    return {
        "id": inv.id,
        "title": inv.title,
        "description": inv.description,
        "status": inv.status,
        "hypothesis": inv.hypothesis or "",
        "disposition": inv.disposition or "undetermined",
        "severity": inv.severity or "unknown",
        "confidence": inv.confidence,
        "root_cause": inv.root_cause or "",
        "first_malicious_at": _iso(inv.first_malicious_at),
        "last_malicious_at": _iso(inv.last_malicious_at),
        "closed_at": _iso(inv.closed_at),
        "connection_id": inv.connection_id,
        "created_at": _iso(inv.created_at),
        "updated_at": _iso(inv.updated_at),
        "counts": counts or {},
    }


def timeline_event(e: TimelineEvent, *, include_raw: bool = False) -> dict:
    data = {
        "id": e.id,
        "investigation_id": e.investigation_id,
        "timestamp": _iso(e.timestamp),
        "timestamp_end": _iso(e.timestamp_end),
        "timestamp_inferred": e.timestamp_inferred,
        "host": e.host,
        "host_id": e.host_id,
        "user": e.user,
        "user_domain": e.user_domain,
        "activity": e.activity,
        "event_type": e.event_type,
        "event_action": e.event_action,
        "event_id": e.event_id,
        "outcome": e.outcome,
        "process": e.process,
        "process_executable": e.process_executable,
        "process_command_line": e.process_command_line,
        "process_entity_id": e.process_entity_id,
        "parent_process": e.parent_process,
        "source_system": e.source_system,
        "source_ip": e.source_ip,
        "destination_ip": e.destination_ip,
        "source_domain": e.source_domain,
        "destination_domain": e.destination_domain,
        "destination_port": e.destination_port,
        "file_name": e.file_name,
        "file_path": e.file_path,
        "file_hash_sha256": e.file_hash_sha256,
        "network": e.network,
        **{f: getattr(e, f) for f in ARTIFACT_FIELDS},
        "is_key": bool(e.is_key),
        "extra": e.extra,
        # trust-separated layers (Part 16/17)
        "analyst_notes": e.analyst_notes,
        "ai_context": e.ai_context,
        "confidence": e.confidence,
        "relevance": e.relevance,
        "tags": e.tags or [],
        # provenance
        "source_kind": e.source_kind,
        "raw_content_format": e.raw_content_format,
        "original_event_reference": e.original_event_reference,
        "originating_query_id": e.originating_query_id,
        "originating_execution_id": e.originating_execution_id,
        "originating_result_id": e.originating_result_id,
        "created_at": _iso(e.created_at),
    }
    if include_raw:
        data["raw_content"] = e.raw_content       # ground truth
    return data


def query(db: Session, q: InvestigationQuery, *, latest_only: bool = True) -> dict:
    executions = sorted(q.executions, key=lambda x: x.started_at.replace(tzinfo=None))
    source_event_ids = [se.event_id for se in q.source_events]
    data = {
        "id": q.id,
        "investigation_id": q.investigation_id,
        "title": q.title,
        "objective": q.objective,
        "reason": q.reason,
        "generation_scope": q.generation_scope,
        "generated_by": q.generated_by,
        "status": q.status,
        "data_source": q.data_source,
        "query_language": q.query_language,
        "query_body": q.query_body,          # read-only, shown for transparency
        "intent_key": q.intent_key,
        "intent_params": q.intent_params,
        "entities": q.entities,
        "time_range": {"start": _iso(q.time_range_start),
                       "end": _iso(q.time_range_end)},
        "source_event_ids": source_event_ids,
        "source_pivot_id": q.source_pivot_id,
        "fingerprint": q.fingerprint,
        "priority": q.priority or 0.0,
        "priority_reasons": q.priority_reasons or [],
        "question_key": q.question_key,
        "duplicate_count": q.duplicate_count or 0,
        "anchor_at": _iso(q.anchor_at),
        "created_at": _iso(q.created_at),
        "executions": [execution_brief(e) for e in executions],
    }
    return data


def execution_brief(e: QueryExecution) -> dict:
    from .services.query_engine import _completeness, completeness_note
    if not e.completeness and e.status in ("complete", "failed"):
        # rows from before completeness was recorded
        e.completeness = "failed" if e.status == "failed" else _completeness(
            e.total_hits, e.stored_results, e.partial, e.total_is_exact)
    return {
        "completeness": e.completeness,
        "completeness_note": completeness_note(e),
        "anchor_at": _iso(e.anchor_at),
        "window_start": _iso(e.window_start),
        "window_end": _iso(e.window_end),
        "id": e.id,
        "query_id": e.query_id,
        "status": e.status,
        "started_at": _iso(e.started_at),
        "finished_at": _iso(e.finished_at),
        "took_ms": e.took_ms,
        "total_hits": e.total_hits,
        "total_is_exact": e.total_is_exact,
        "stored_results": e.stored_results,
        "partial": e.partial,
        "error": e.error,
        "has_evaluation": e.evaluation is not None,
        "evaluation_id": e.evaluation.id if e.evaluation else None,
    }


def query_result(r: QueryResult, *, include_raw: bool = False) -> dict:
    data = {
        "id": r.id,
        "execution_id": r.execution_id,
        "seq": r.seq,
        "source_ref": r.source_ref,
        "timestamp": _iso(r.timestamp),
        "summary": r.summary,
        "added_event_id": r.added_event_id,
        "verdict": r.verdict,
    }
    if include_raw:
        data["raw_content"] = r.raw_content
    return data


def evaluation(ev: Evaluation) -> dict:
    # Compact tally of per-row verdicts over the execution's results, so the
    # (deliberately terse) evaluation summary can show the distribution.
    counts = {"relevant": 0, "relevant_new": 0, "irrelevant": 0, "unrated": 0}
    results = ev.execution.results if ev.execution else []
    for r in results:
        counts[r.verdict if r.verdict in counts else "unrated"] += 1
    return {
        "id": ev.id,
        "execution_id": ev.execution_id,
        "evaluated_by": ev.evaluated_by,
        "created_at": _iso(ev.created_at),
        "summary": ev.summary,
        "relevance": ev.relevance,
        "relevance_explanation": ev.relevance_explanation,
        "key_findings": ev.key_findings or [],
        "recommended_evidence": _evidence(ev, results),
        "via": ev.via or (ev.evaluated_by or "").split(" ")[0],
        "fallback_reason": ev.fallback_reason,
        "verdict_counts": counts,
        "suggested_pivots": [pivot(p) for p in
                             sorted(ev.pivots, key=lambda x: x.label)],
    }


def _evidence(ev: Evaluation, results) -> list[dict]:
    by_id = {r.id: r for r in results}
    out = []
    for item in ev.recommended_evidence or []:
        r = by_id.get(item.get("result_id"))
        out.append({**item,
                    "timestamp": _iso(r.timestamp) if r else None,
                    "activity": (r.summary or {}).get("activity") if r else None,
                    "added_event_id": r.added_event_id if r else None})
    return out


def pivot(p: SuggestedPivot) -> dict:
    src = p.evaluation.execution.query if p.evaluation and p.evaluation.execution else None
    return {
        "source_query_id": src.id if src else None,
        "source_query_title": src.title if src else None,
        "id": p.id,
        "evaluation_id": p.evaluation_id,
        "label": p.label,
        "reason": p.reason,
        "intent_key": p.intent_key,
        "intent_params": p.intent_params,
        "entities": p.entities,
        "time_range": {"start": _iso(p.time_range_start),
                       "end": _iso(p.time_range_end)},
        "status": p.status,
        "accepted_query_id": p.accepted_query_id,
    }


def question(q: InvestigationQuestion, counts: dict | None = None) -> dict:
    return {
        "id": q.id, "investigation_id": q.investigation_id, "key": q.key,
        "text": q.text, "status": q.status, "answer": q.answer or "",
        "evidence_event_ids": q.evidence_event_ids or [], "sort": q.sort,
        "builtin": bool(q.builtin),
        "query_counts": (counts or {}).get(q.key, {"total": 0, "executed": 0,
                                                   "ready": 0}),
    }


def action(a: ContainmentAction) -> dict:
    return {
        "id": a.id, "investigation_id": a.investigation_id, "kind": a.kind,
        "target": a.target, "status": a.status, "owner": a.owner or "",
        "notes": a.notes or "", "created_at": _iso(a.created_at),
        "updated_at": _iso(a.updated_at),
    }
