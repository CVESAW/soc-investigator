"""Case management: disposition, incident questions, scope board, containment
actions, key events, the case brief, and the pivot inbox."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import serializers
from ..db import get_db
from ..models import (ContainmentAction, Entity, Evaluation, InvestigationQuery,
                     InvestigationQuestion, QueryExecution, SuggestedPivot,
                     TimelineEvent)
from ..schemas.api import (BulkPivotRequest, CreateActionRequest,
                          CreateQuestionRequest, KeyEventRequest,
                          UpdateActionRequest, UpdateEntityRequest,
                          UpdateInvestigationRequest, UpdateQuestionRequest)
from ..services import casework, engine, query_engine
from .investigations import _counts

router = APIRouter(prefix="/api", tags=["casework"])


def _inv(db: Session, inv_id: str):
    try:
        return engine.get_investigation(db, inv_id)
    except engine.EngineError as exc:
        raise HTTPException(404, str(exc))


# ---- disposition / close gate ----

@router.patch("/investigations/{inv_id}")
def update_investigation(inv_id: str, body: UpdateInvestigationRequest,
                         db: Session = Depends(get_db)):
    inv = _inv(db, inv_id)
    fields = body.model_dump(exclude_unset=True, exclude={"force", "status"})
    clearable = {"confidence", "first_malicious_at", "last_malicious_at"}
    for name, value in fields.items():
        if value is None and name not in clearable:
            continue
        if isinstance(value, datetime) and value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        setattr(inv, name, value)
    if body.status is not None and body.status != inv.status:
        if body.status == "closed":
            unmet = casework.close_check(db, inv)
            if unmet and not body.force:
                db.rollback()
                raise HTTPException(409, "Cannot close: " + "; ".join(unmet))
            inv.closed_at = datetime.now(timezone.utc)
        else:
            inv.closed_at = None
        inv.status = body.status
    db.commit()
    return serializers.investigation(inv, counts=_counts(db, inv_id))


@router.get("/investigations/{inv_id}/close-check")
def close_check(inv_id: str, db: Session = Depends(get_db)):
    unmet = casework.close_check(db, _inv(db, inv_id))
    return {"ok": not unmet, "unmet": unmet}


@router.get("/investigations/{inv_id}/brief")
def case_brief(inv_id: str, db: Session = Depends(get_db)):
    _inv(db, inv_id)
    return {"text": casework.case_context(db, inv_id).text}


# ---- incident questions ----

@router.get("/investigations/{inv_id}/questions")
def list_questions(inv_id: str, db: Session = Depends(get_db)):
    _inv(db, inv_id)
    qs = casework.questions(db, inv_id)
    db.commit()                                   # seeding of older cases
    counts = casework.query_counts_by_question(db, inv_id)
    return [serializers.question(q, counts) for q in qs]


@router.post("/investigations/{inv_id}/questions", status_code=201)
def add_question(inv_id: str, body: CreateQuestionRequest,
                 db: Session = Depends(get_db)):
    _inv(db, inv_id)
    last = max((q.sort for q in casework.questions(db, inv_id)), default=0)
    q = InvestigationQuestion(investigation_id=inv_id, key="custom",
                              text=body.text.strip(), sort=last + 10)
    db.add(q)
    db.commit()
    return serializers.question(q)


@router.patch("/questions/{question_id}")
def update_question(question_id: str, body: UpdateQuestionRequest,
                    db: Session = Depends(get_db)):
    q = db.get(InvestigationQuestion, question_id)
    if q is None:
        raise HTTPException(404, "Question not found.")
    for name, value in body.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(q, name, value)
    db.commit()
    counts = casework.query_counts_by_question(db, q.investigation_id)
    return serializers.question(q, counts)


@router.delete("/questions/{question_id}", status_code=204)
def delete_question(question_id: str, db: Session = Depends(get_db)):
    q = db.get(InvestigationQuestion, question_id)
    if q is None:
        raise HTTPException(404, "Question not found.")
    if q.builtin:
        raise HTTPException(400, "Built-in questions cannot be deleted; mark "
                                 "them not applicable instead.")
    db.delete(q)
    db.commit()


# ---- scope board ----

@router.get("/investigations/{inv_id}/scope")
def get_scope(inv_id: str, db: Session = Depends(get_db)):
    _inv(db, inv_id)
    return casework.scope(db, inv_id)


@router.patch("/entities/{entity_id}")
def update_entity(entity_id: str, body: UpdateEntityRequest,
                  db: Session = Depends(get_db)):
    e = db.get(Entity, entity_id)
    if e is None:
        raise HTTPException(404, "Entity not found.")
    if body.scope_status is not None:
        e.scope_status = body.scope_status
    if body.scope_note is not None:
        e.scope_note = body.scope_note
    db.commit()
    row = next((r for r in casework.scope(db, e.investigation_id)
                if r["id"] == e.id), None)
    return row or casework.scope_entity(e)


# ---- containment ----

@router.get("/investigations/{inv_id}/actions")
def list_actions(inv_id: str, db: Session = Depends(get_db)):
    _inv(db, inv_id)
    rows = (db.query(ContainmentAction)
            .filter(ContainmentAction.investigation_id == inv_id)
            .order_by(ContainmentAction.created_at).all())
    return [serializers.action(a) for a in rows]


@router.post("/investigations/{inv_id}/actions", status_code=201)
def add_action(inv_id: str, body: CreateActionRequest,
               db: Session = Depends(get_db)):
    _inv(db, inv_id)
    a = ContainmentAction(investigation_id=inv_id, **body.model_dump())
    db.add(a)
    db.commit()
    return serializers.action(a)


@router.post("/investigations/{inv_id}/actions/suggest")
def suggest_actions(inv_id: str, db: Session = Depends(get_db)):
    _inv(db, inv_id)
    casework.suggest_actions(db, inv_id)
    return list_actions(inv_id, db)


@router.patch("/actions/{action_id}")
def update_action(action_id: str, body: UpdateActionRequest,
                  db: Session = Depends(get_db)):
    a = db.get(ContainmentAction, action_id)
    if a is None:
        raise HTTPException(404, "Action not found.")
    for name, value in body.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(a, name, value)
    db.commit()
    return serializers.action(a)


@router.delete("/actions/{action_id}", status_code=204)
def delete_action(action_id: str, db: Session = Depends(get_db)):
    a = db.get(ContainmentAction, action_id)
    if a is None:
        raise HTTPException(404, "Action not found.")
    db.delete(a)
    db.commit()


# ---- key events ----

@router.put("/investigations/{inv_id}/events/{event_id}/key")
def set_key_event(inv_id: str, event_id: str, body: KeyEventRequest,
                  db: Session = Depends(get_db)):
    event = db.get(TimelineEvent, event_id)
    if event is None or event.investigation_id != inv_id:
        raise HTTPException(404, "Event not found.")
    event.is_key = body.is_key
    db.commit()
    return serializers.timeline_event(event)


# ---- pivot inbox ----

@router.get("/investigations/{inv_id}/pivots")
def list_pivots(inv_id: str, status: str | None = None,
                db: Session = Depends(get_db)):
    q = (db.query(SuggestedPivot)
         .join(Evaluation, Evaluation.id == SuggestedPivot.evaluation_id)
         .join(QueryExecution, QueryExecution.id == Evaluation.execution_id)
         .join(InvestigationQuery, InvestigationQuery.id == QueryExecution.query_id)
         .filter(InvestigationQuery.investigation_id == inv_id))
    if status:
        q = q.filter(SuggestedPivot.status == status)
    rows = q.order_by(Evaluation.created_at.desc(), SuggestedPivot.label).all()
    return [serializers.pivot(p) for p in rows]


@router.post("/pivots/bulk")
def bulk_pivots(body: BulkPivotRequest, db: Session = Depends(get_db)):
    results = []
    for pid in body.pivot_ids:
        try:
            if body.action == "accept":
                query = query_engine.accept_pivot(db, pid)
                results.append({"id": pid, "ok": True, "query_id": query.id})
            else:
                query_engine.dismiss_pivot(db, pid)
                results.append({"id": pid, "ok": True})
        except engine.EngineError as exc:
            db.rollback()
            results.append({"id": pid, "ok": False, "error": str(exc)})
    return {"results": results}
