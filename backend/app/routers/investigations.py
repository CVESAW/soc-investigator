"""Investigations, timeline events, notes, tags, provenance."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from .. import serializers
from ..db import get_db
from ..models import (AnalystNote, Evaluation, EventCoverage, Investigation,
                     InvestigationQuery, InvestigationQuestion, ProvenanceLink,
                     QueryExecution, SuggestedPivot, TimelineEvent)
from ..schemas.api import (AddResultsRequest, CreateInvestigationRequest,
                          NoteRequest, PasteEventRequest, TagRequest)
from ..services import engine, export, provenance
from ..services.normalizer import NormalizationError

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


def _counts(db: Session, inv_id: str) -> dict:
    events = db.query(func.count(TimelineEvent.id)).filter(
        TimelineEvent.investigation_id == inv_id).scalar()
    queries = db.query(func.count(InvestigationQuery.id)).filter(
        InvestigationQuery.investigation_id == inv_id).scalar()
    uncovered = (db.query(func.count(EventCoverage.id))
                 .join(TimelineEvent, TimelineEvent.id == EventCoverage.event_id)
                 .filter(TimelineEvent.investigation_id == inv_id,
                         EventCoverage.query_id.is_(None))
                 .scalar())
    ready = db.query(func.count(InvestigationQuery.id)).filter(
        InvestigationQuery.investigation_id == inv_id,
        InvestigationQuery.status == "ready").scalar()
    pending_pivots = (db.query(func.count(SuggestedPivot.id))
                      .join(Evaluation, Evaluation.id == SuggestedPivot.evaluation_id)
                      .join(QueryExecution,
                            QueryExecution.id == Evaluation.execution_id)
                      .join(InvestigationQuery,
                            InvestigationQuery.id == QueryExecution.query_id)
                      .filter(InvestigationQuery.investigation_id == inv_id,
                              SuggestedPivot.status == "suggested").scalar())
    open_questions = db.query(func.count(InvestigationQuestion.id)).filter(
        InvestigationQuestion.investigation_id == inv_id,
        InvestigationQuestion.status.in_(("unknown", "partial"))).scalar()
    return {"events": events, "queries": queries,
            "uncovered_intents": uncovered, "ready_queries": ready,
            "pending_pivots": pending_pivots, "open_questions": open_questions}


@router.get("")
def list_investigations(db: Session = Depends(get_db)):
    invs = db.query(Investigation).order_by(Investigation.updated_at.desc()).all()
    return [serializers.investigation(i, counts=_counts(db, i.id)) for i in invs]


@router.post("", status_code=201)
def create_investigation(body: CreateInvestigationRequest,
                         db: Session = Depends(get_db)):
    inv = engine.create_investigation(db, body.title, body.description,
                                      body.connection_id)
    return serializers.investigation(inv, counts=_counts(db, inv.id))


@router.get("/{inv_id}")
def get_investigation(inv_id: str, db: Session = Depends(get_db)):
    try:
        inv = engine.get_investigation(db, inv_id)
    except engine.EngineError as exc:
        raise HTTPException(404, str(exc))
    return serializers.investigation(inv, counts=_counts(db, inv_id))


@router.delete("/{inv_id}", status_code=204)
def delete_investigation(inv_id: str, db: Session = Depends(get_db)):
    inv = db.get(Investigation, inv_id)
    if inv is None:
        raise HTTPException(404, "Investigation not found.")
    # Events, queries, executions, results, evaluations, pivots, coverage and
    # entities all cascade from the investigation via their FKs. ProvenanceLink
    # is keyed by investigation_id without a hard FK (to avoid a query<->pivot
    # cycle), so remove those rows explicitly.
    db.query(ProvenanceLink).filter(
        ProvenanceLink.investigation_id == inv_id).delete()
    db.delete(inv)
    db.commit()


# ---- timeline ----

@router.get("/{inv_id}/timeline")
def get_timeline(inv_id: str,
                 q: str | None = Query(None, description="text filter"),
                 event_type: str | None = None,
                 user: str | None = None,
                 host: str | None = None,
                 db: Session = Depends(get_db)):
    query = db.query(TimelineEvent).filter(
        TimelineEvent.investigation_id == inv_id)
    if event_type:
        query = query.filter(TimelineEvent.event_type == event_type)
    if user:
        query = query.filter(TimelineEvent.user == user.lower())
    if host:
        query = query.filter(TimelineEvent.host.ilike(f"%{host.lower()}%"))
    events = query.order_by(TimelineEvent.timestamp).all()
    if q:
        needle = q.lower()
        events = [e for e in events if needle in (
            (e.activity or "") + (e.process_command_line or "") +
            (e.user or "") + (e.host or "") + (e.analyst_notes or "")
        ).lower()]
    return [serializers.timeline_event(e) for e in events]


@router.post("/{inv_id}/events", status_code=201)
def paste_event(inv_id: str, body: PasteEventRequest,
                db: Session = Depends(get_db)):
    try:
        event = engine.add_pasted_event(db, inv_id, body.raw)
    except NormalizationError as exc:
        raise HTTPException(422, f"Could not normalize event: {exc}")
    except engine.EngineError as exc:
        raise HTTPException(404, str(exc))
    return serializers.timeline_event(event, include_raw=True)


@router.get("/{inv_id}/events/{event_id}")
def get_event(inv_id: str, event_id: str, db: Session = Depends(get_db)):
    event = db.get(TimelineEvent, event_id)
    if event is None or event.investigation_id != inv_id:
        raise HTTPException(404, "Event not found.")
    data = serializers.timeline_event(event, include_raw=True)
    data["provenance"] = provenance.chain_for_event(db, event_id)
    data["notes"] = [{"id": n.id, "text": n.text,
                      "created_at": n.created_at.isoformat()}
                     for n in sorted(event.notes, key=lambda x: x.created_at)]
    return data


@router.put("/{inv_id}/events/{event_id}/notes")
def set_note(inv_id: str, event_id: str, body: NoteRequest,
             db: Session = Depends(get_db)):
    """Analyst note. NEVER touched by AI (Part 17)."""
    event = db.get(TimelineEvent, event_id)
    if event is None or event.investigation_id != inv_id:
        raise HTTPException(404, "Event not found.")
    event.analyst_notes = body.text
    db.commit()
    return serializers.timeline_event(event)


@router.put("/{inv_id}/events/{event_id}/tags")
def set_tags(inv_id: str, event_id: str, body: TagRequest,
             db: Session = Depends(get_db)):
    event = db.get(TimelineEvent, event_id)
    if event is None or event.investigation_id != inv_id:
        raise HTTPException(404, "Event not found.")
    event.tags = sorted(set(t.strip() for t in body.tags if t.strip()))
    db.commit()
    return serializers.timeline_event(event)


@router.post("/{inv_id}/timeline/add-results", status_code=201)
def add_results_to_timeline(inv_id: str, body: AddResultsRequest,
                            db: Session = Depends(get_db)):
    """Promote selected query results to the timeline (Part 8)."""
    added = []
    for result_id in body.result_ids:
        try:
            event = engine.add_result_to_timeline(db, inv_id, result_id)
            added.append(serializers.timeline_event(event))
        except engine.EngineError as exc:
            raise HTTPException(400, str(exc))
    return {"added": added, "count": len(added)}


@router.get("/{inv_id}/provenance")
def get_provenance(inv_id: str, db: Session = Depends(get_db)):
    return provenance.links_for_investigation(db, inv_id)


# ---- exports ----

def _get_inv(db: Session, inv_id: str) -> Investigation:
    inv = db.get(Investigation, inv_id)
    if inv is None:
        raise HTTPException(404, "Investigation not found.")
    return inv


def _slug(title: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "-"
                   for c in title.lower())[:60].strip("-") or "investigation"


def _download(content: str, filename: str, media_type: str) -> Response:
    return Response(
        content=content, media_type=f"{media_type}; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/{inv_id}/export/timeline.csv")
def export_timeline_csv(inv_id: str, db: Session = Depends(get_db)):
    inv = _get_inv(db, inv_id)
    return _download(export.timeline_csv(db, inv),
                     f"timeline-{_slug(inv.title)}.csv", "text/csv")


@router.get("/{inv_id}/export/report.md")
def export_report(inv_id: str, db: Session = Depends(get_db)):
    inv = _get_inv(db, inv_id)
    return _download(export.report_markdown(db, inv),
                     f"report-{_slug(inv.title)}.md", "text/markdown")


@router.get("/{inv_id}/export/iocs.md")
def export_iocs(inv_id: str, db: Session = Depends(get_db)):
    inv = _get_inv(db, inv_id)
    return _download(export.iocs_markdown(db, inv),
                     f"iocs-{_slug(inv.title)}.md", "text/markdown")
