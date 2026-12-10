"""Query generation, execution, results, evaluation, pivots."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from .. import serializers
from ..config import settings
from ..db import get_db
from ..models import (Entity, Evaluation, InvestigationQuery, QueryExecution,
                     QueryResult, SuggestedPivot)
from ..schemas.ai import EntityRef
from ..schemas.api import (AutoRunRequest, BulkQueryRequest,
                          CreateManualQueryRequest, DraftQueryRequest,
                          GenerateRequest, SetVerdictRequest)
from ..services import automation, engine, query_engine, queue
from ..services.ai import get_provider

router = APIRouter(prefix="/api", tags=["queries"])


# ---- generation (Part 2) ----

@router.post("/investigations/{inv_id}/generate")
def generate(inv_id: str, body: GenerateRequest, db: Session = Depends(get_db)):
    try:
        created = query_engine.generate_queries(db, inv_id, body.scope)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))
    return {"scope": body.scope,
            "created": [serializers.query(db, q) for q in created],
            "count": len(created)}


@router.post("/investigations/{inv_id}/auto-run")
def auto_run(inv_id: str, body: AutoRunRequest, db: Session = Depends(get_db)):
    """Run the automation pipeline (generate/execute/evaluate/enumerate).
    mode='full' does a full investigate now; mode='configured' does only what the
    auto_* settings enable."""
    try:
        summary = automation.run(db, inv_id, mode=body.mode)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))
    return summary


@router.get("/investigations/{inv_id}/queries")
def list_queries(inv_id: str, status: str | None = None,
                 db: Session = Depends(get_db)):
    # Priority depends on question and scope status, which the analyst changes
    # between requests: refresh it for the unexecuted queue.
    queue.prioritize(db, inv_id)
    db.commit()
    q = db.query(InvestigationQuery).filter(
        InvestigationQuery.investigation_id == inv_id)
    if status:
        q = q.filter(InvestigationQuery.status == status)
    queries = q.order_by(InvestigationQuery.created_at.desc()).all()
    return [serializers.query(db, x) for x in queries]


@router.get("/queries/{query_id}")
def get_query(query_id: str, db: Session = Depends(get_db)):
    q = db.get(InvestigationQuery, query_id)
    if q is None:
        raise HTTPException(404, "Query not found.")
    return serializers.query(db, q)


@router.post("/investigations/{inv_id}/queries")
def create_manual_query(inv_id: str, body: CreateManualQueryRequest,
                        db: Session = Depends(get_db)):
    """Analyst-authored plaintext query. Created ready -- never auto-executed."""
    try:
        q = query_engine.create_manual_query(
            db, inv_id, title=body.title, query_text=body.query,
            start=body.time_range_start, end=body.time_range_end)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))
    return serializers.query(db, q)


@router.post("/investigations/{inv_id}/queries/draft")
def draft_manual_query(inv_id: str, body: DraftQueryRequest,
                       db: Session = Depends(get_db)):
    """Draft a plaintext Lucene query from a plain-English title. Returns text
    for the analyst to review/edit -- nothing is persisted or executed."""
    try:
        engine.get_investigation(db, inv_id)
    except engine.EngineError as exc:
        raise HTTPException(404, str(exc))
    known_kinds = {"user", "host", "ip", "hash", "process", "domain"}
    entities = [EntityRef(kind=e.kind, value=e.value)
                for e in db.query(Entity)
                .filter(Entity.investigation_id == inv_id).all()
                if e.kind in known_kinds]
    query_text = get_provider().draft_query(body.title, entities)
    return {"title": body.title, "query": query_text}


@router.post("/queries/{query_id}/reject")
def reject_query(query_id: str, db: Session = Depends(get_db)):
    try:
        q = query_engine.reject_query(db, query_id)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))
    return serializers.query(db, q)


@router.post("/queries/{query_id}/restore")
def restore_query(query_id: str, db: Session = Depends(get_db)):
    try:
        q = query_engine.restore_query(db, query_id)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))
    return serializers.query(db, q)


@router.post("/queries/bulk")
def bulk_queries(body: BulkQueryRequest, db: Session = Depends(get_db)):
    """Run, reject, restore or review several queries, one after another.
    review = run if not yet run, AI-evaluate, and (every_line) AI-review
    every stored row."""
    ops = {"execute": query_engine.execute_query,
           "reject": query_engine.reject_query,
           "restore": query_engine.restore_query,
           "review": lambda db, qid: query_engine.run_and_review(
               db, qid, every_line=body.every_line)}
    results = []
    for qid in body.query_ids:
        try:
            out = ops[body.action](db, qid)
            q = db.get(InvestigationQuery, qid)
            item = {"id": qid, "ok": True, "status": q.status if q else None}
            if body.action == "execute" and out.status == "failed":
                item.update(ok=False, error=out.error)
            if body.action == "review":
                item.update(out)
                item["ok"] = "error" not in out
            results.append(item)
        except engine.EngineError as exc:
            db.rollback()
            results.append({"id": qid, "ok": False, "error": str(exc)})
    return {"results": results}


# ---- execution (Part 3) ----

@router.post("/queries/{query_id}/execute")
def execute(query_id: str, db: Session = Depends(get_db)):
    try:
        execution = query_engine.execute_query(db, query_id)
    except engine.EngineError as exc:
        raise HTTPException(404, str(exc))
    if execution.status == "failed":
        return {"execution": serializers.execution_brief(execution),
                "error": execution.error}
    return {"execution": serializers.execution_brief(execution)}


@router.get("/executions/{execution_id}")
def get_execution(execution_id: str, db: Session = Depends(get_db)):
    execution = db.get(QueryExecution, execution_id)
    if execution is None:
        raise HTTPException(404, "Execution not found.")
    return serializers.execution_brief(execution)


# ---- results (Part 8) -- paginated, filterable ----

@router.get("/executions/{execution_id}/results")
def get_results(execution_id: str,
                page: int = Query(1, ge=1),
                page_size: int = Query(settings.results_page_size, ge=1, le=500),
                q: str | None = None,
                event_type: str | None = None,
                include_raw: bool = False,
                db: Session = Depends(get_db)):
    execution = db.get(QueryExecution, execution_id)
    if execution is None:
        raise HTTPException(404, "Execution not found.")

    query = db.query(QueryResult).filter(
        QueryResult.execution_id == execution_id)
    all_rows = query.order_by(QueryResult.seq).all()

    # in-memory filter over the stored summary (result sets are bounded by
    # max_results_per_execution, so this is safe and keeps the API simple)
    if event_type:
        all_rows = [r for r in all_rows
                    if r.summary.get("event_type") == event_type]
    if q:
        needle = q.lower()
        all_rows = [r for r in all_rows
                    if needle in str(r.summary).lower()]

    total = len(all_rows)
    start = (page - 1) * page_size
    rows = all_rows[start:start + page_size]
    return {
        "execution_id": execution_id,
        "page": page,
        "page_size": page_size,
        "returned": len(rows),
        "filtered_total": total,
        "stored_total": execution.stored_results,
        "backend_total_hits": execution.total_hits,
        "backend_total_is_exact": execution.total_is_exact,
        "partial": execution.partial,
        "results": [serializers.query_result(r, include_raw=include_raw)
                    for r in rows],
    }


_FACET_KEYS = ("host", "user", "process", "parent_process", "event_action",
               "destination_ip", "source_ip", "dns_question", "registry_path",
               "target_process")


@router.get("/executions/{execution_id}/facets")
def get_facets(execution_id: str, db: Session = Depends(get_db)):
    """Top values per field, and values seen once (rare) in stored rows. When
    the backend aggregated over ALL hits at execution time those counts are
    used for the top values, so truncation does not distort the picture."""
    from collections import Counter
    execution = db.get(QueryExecution, execution_id)
    if execution is None:
        raise HTTPException(404, "Execution not found.")
    counters = {k: Counter() for k in _FACET_KEYS}
    for (summary,) in db.query(QueryResult.summary).filter(
            QueryResult.execution_id == execution_id):
        for k in _FACET_KEYS:
            v = (summary or {}).get(k)
            if v not in (None, ""):
                counters[k][str(v)] += 1
    stored = {k: [{"value": v, "count": n} for v, n in c.most_common(10)]
              for k, c in counters.items() if c}
    rare = {k: [{"value": v, "count": 1} for v, n in c.items() if n == 1][:25]
            for k, c in counters.items()
            if len(c) > 1 and any(n == 1 for n in c.values())}
    backend = {k: v for k, v in (execution.facets or {}).items() if v}
    fields = {**stored, **backend} if backend else stored
    return {"source": "backend" if backend else "stored",
            "fields": fields, "rare": rare}


@router.get("/results/{result_id}")
def get_result(result_id: str, db: Session = Depends(get_db)):
    r = db.get(QueryResult, result_id)
    if r is None:
        raise HTTPException(404, "Result not found.")
    return serializers.query_result(r, include_raw=True)


@router.patch("/results/{result_id}/verdict")
def set_result_verdict(result_id: str, body: SetVerdictRequest,
                       db: Session = Depends(get_db)):
    """Analyst override of a per-row evaluation verdict."""
    r = db.get(QueryResult, result_id)
    if r is None:
        raise HTTPException(404, "Result not found.")
    r.verdict = body.verdict
    db.commit()
    return serializers.query_result(r)


@router.post("/executions/{execution_id}/add-relevant", status_code=201)
def add_relevant_to_timeline(execution_id: str, db: Session = Depends(get_db)):
    """Promote every result of this execution whose verdict is relevant (or a
    relevant new finding) and that is not already on the timeline."""
    execution = db.get(QueryExecution, execution_id)
    if execution is None:
        raise HTTPException(404, "Execution not found.")
    query = db.get(InvestigationQuery, execution.query_id)
    rows = (db.query(QueryResult)
            .filter(QueryResult.execution_id == execution_id,
                    QueryResult.verdict.in_(("relevant", "relevant_new")),
                    QueryResult.added_event_id.is_(None))
            .order_by(QueryResult.seq).all())
    added = 0
    for r in rows:
        try:
            engine.add_result_to_timeline(db, query.investigation_id, r.id)
            added += 1
        except engine.EngineError:
            continue
    return {"added": added}


# ---- evaluation (Part 4) ----

@router.post("/executions/{execution_id}/evaluate")
def evaluate(execution_id: str, db: Session = Depends(get_db)):
    try:
        evaluation = query_engine.evaluate_execution(db, execution_id)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))
    return serializers.evaluation(evaluation)


@router.post("/executions/{execution_id}/ai-review")
def ai_review(execution_id: str, db: Session = Depends(get_db)):
    """Full per-line AI review of every stored result (batched past the context
    sample). Sets each row's verdict; returns the tally."""
    try:
        return query_engine.ai_review_all_results(db, execution_id)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))


@router.get("/executions/{execution_id}/evaluation")
def get_evaluation(execution_id: str, db: Session = Depends(get_db)):
    execution = db.get(QueryExecution, execution_id)
    if execution is None or execution.evaluation is None:
        raise HTTPException(404, "No evaluation for this execution.")
    return serializers.evaluation(execution.evaluation)


# ---- pivots (Part 4/5) ----

@router.post("/pivots/{pivot_id}/accept")
def accept_pivot(pivot_id: str, db: Session = Depends(get_db)):
    """Create a new suggested query from a pivot. Does NOT execute it."""
    try:
        query = query_engine.accept_pivot(db, pivot_id)
    except engine.EngineError as exc:
        raise HTTPException(400, str(exc))
    return serializers.query(db, query)


@router.post("/pivots/{pivot_id}/dismiss")
def dismiss_pivot(pivot_id: str, db: Session = Depends(get_db)):
    try:
        query_engine.dismiss_pivot(db, pivot_id)
    except engine.EngineError as exc:
        raise HTTPException(404, str(exc))
    return {"ok": True}
