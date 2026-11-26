"""
Investigation engine (Part 11).

The SIEM-agnostic core. Understands timeline events, tracks query coverage,
drives query generation / execution / evaluation, promotes selected results to
the timeline, and records provenance. It never speaks Elasticsearch (that is the
adapter) and never calls an LLM directly (that is the AI provider).

The engine is the single writer of trust-sensitive state, so the invariants in
Part 16 are enforced in one place:
  * raw_content is written once, at event creation, and never updated.
  * AI code paths write ai_context / Evaluation / SuggestedPivot rows only.
  * query execution and evaluation happen only when explicitly invoked.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..models import (Entity, EventCoverage, EventEntity, Evaluation,
                     Investigation, InvestigationQuery, QueryExecution,
                     QueryResult, QuerySourceEvent, SuggestedPivot,
                     TimelineEvent, utcnow)
from ..schemas.ai import GeneratedQueryPlan, PivotSuggestion
from ..schemas.canonical import CanonicalEvent
from ..schemas.intents import QueryIntent, TimeWindow
from . import provenance, templates
from .ai import (EvaluationContext, EventForAI, ResultForAI, get_provider)
from .normalizer import extract_entities, normalize_raw


class EngineError(RuntimeError):
    """Analyst-safe engine error."""


# Typed artifact fields shared by CanonicalEvent and TimelineEvent.
ARTIFACT_FIELDS = ("logon_type", "logon_id", "target_process", "granted_access",
                   "registry_path", "registry_value", "service_name",
                   "task_name", "script_block_text", "pipe_name")


# ---------------------------------------------------------------------------
# investigations
# ---------------------------------------------------------------------------

def create_investigation(db: Session, title: str, description: str = "",
                         connection_id: str | None = None) -> Investigation:
    inv = Investigation(title=title.strip() or "Untitled investigation",
                        description=description.strip(),
                        connection_id=connection_id)
    db.add(inv)
    db.flush()
    from . import casework
    casework.seed_questions(db, inv.id)
    db.commit()
    return inv


def get_investigation(db: Session, inv_id: str) -> Investigation:
    inv = db.get(Investigation, inv_id)
    if inv is None:
        raise EngineError(f"Investigation {inv_id} not found.")
    return inv


# ---------------------------------------------------------------------------
# timeline events (Part 1, 7, 8)
# ---------------------------------------------------------------------------

def add_pasted_event(db: Session, inv_id: str, raw_text: str) -> TimelineEvent:
    """Normalize a pasted raw JSON event and add it to the timeline."""
    get_investigation(db, inv_id)
    canonical, _fmt = normalize_raw(raw_text)
    existing = _event_for_source(db, inv_id, canonical.original_event_reference)
    if existing is not None:
        return existing                  # same source document already on it
    event = _persist_event(db, inv_id, canonical, source_kind="pasted")
    db.commit()
    return event


def _event_for_source(db: Session, inv_id: str, ref: str | None
                      ) -> TimelineEvent | None:
    """The timeline event already holding this source document, if any. One
    source document is one timeline row however many queries return it."""
    if not ref:
        return None
    return (db.query(TimelineEvent)
            .filter(TimelineEvent.investigation_id == inv_id,
                    TimelineEvent.original_event_reference == ref)
            .order_by(TimelineEvent.created_at).first())


def add_result_to_timeline(db: Session, inv_id: str, result_id: str
                           ) -> TimelineEvent:
    """Promote one query result to the timeline (Part 8). Preserves raw content,
    source, originating query, and full provenance."""
    result = db.get(QueryResult, result_id)
    if result is None:
        raise EngineError(f"Result {result_id} not found.")
    execution = db.get(QueryExecution, result.execution_id)
    query = db.get(InvestigationQuery, execution.query_id)
    if query.investigation_id != inv_id:
        raise EngineError("Result does not belong to this investigation.")

    if result.added_event_id:
        existing = db.get(TimelineEvent, result.added_event_id)
        if existing:
            return existing

    # The same source document may already be on the timeline via another
    # query: link this result to that row instead of adding a duplicate.
    existing = _event_for_source(db, inv_id, result.source_ref)
    if existing is not None:
        result.added_event_id = existing.id
        provenance.record(db, inv_id, "execution", execution.id, "selected",
                          "event", existing.id)
        db.commit()
        return existing

    # Promote exactly the normalized row the analyst reviewed. Re-normalizing
    # raw_content is only a fallback for rows stored before canonical existed:
    # for SIEM results raw_content is the flat source record, which normalizes
    # differently from the ECS document the result row was built from.
    canonical = None
    if result.canonical:
        try:
            canonical = CanonicalEvent.model_validate(
                {**result.canonical, "raw_content": result.raw_content})
        except Exception:
            canonical = None
    if canonical is None:
        canonical = _legacy_canonical(result)
    canonical.original_event_reference = result.source_ref

    event = _persist_event(db, inv_id, canonical, source_kind="query_result",
                           originating_query_id=query.id,
                           originating_execution_id=execution.id,
                           originating_result_id=result.id)
    result.added_event_id = event.id

    provenance.record(db, inv_id, "execution", execution.id, "selected",
                      "event", event.id)
    db.commit()
    return event


def _legacy_canonical(result: QueryResult) -> CanonicalEvent:
    try:
        canonical, _ = normalize_raw(result.raw_content)
        return canonical
    except Exception:
        return CanonicalEvent(
            timestamp=result.timestamp or utcnow(),
            raw_content=result.raw_content, raw_content_format="json",
            **{k: result.summary.get(k) for k in ("host", "user", "event_type",
                                                   "event_action", "process",
                                                   "source_ip", "destination_ip")
               if result.summary.get(k)})


def _persist_event(db: Session, inv_id: str, canonical: CanonicalEvent, *,
                   source_kind: str, originating_query_id: str | None = None,
                   originating_execution_id: str | None = None,
                   originating_result_id: str | None = None) -> TimelineEvent:
    fh = canonical.file_hash
    net = canonical.network.model_dump() if canonical.network else None
    event = TimelineEvent(
        investigation_id=inv_id,
        timestamp=canonical.timestamp,
        timestamp_end=canonical.timestamp_end,
        timestamp_inferred=canonical.timestamp_inferred,
        host=canonical.host, host_id=canonical.host_id,
        user=canonical.user, user_domain=canonical.user_domain,
        activity=canonical.activity,
        event_type=canonical.event_type,
        event_action=canonical.event_action,
        event_id=canonical.event_id,
        process=canonical.process,
        process_executable=canonical.process_executable,
        process_command_line=canonical.process_command_line,
        process_entity_id=canonical.process_entity_id,
        parent_process=canonical.parent_process,
        parent_process_entity_id=canonical.parent_process_entity_id,
        source_system=canonical.source_system,
        source_ip=canonical.source_ip, destination_ip=canonical.destination_ip,
        source_domain=canonical.source_domain,
        destination_domain=canonical.destination_domain,
        destination_port=canonical.destination_port,
        file_name=canonical.file_name, file_path=canonical.file_path,
        file_hash_md5=fh.md5 if fh else None,
        file_hash_sha1=fh.sha1 if fh else None,
        file_hash_sha256=fh.sha256 if fh else None,
        network=net,
        outcome=canonical.outcome,
        **{f: getattr(canonical, f) for f in ARTIFACT_FIELDS},
        extra=canonical.extra or None,
        raw_content=canonical.raw_content,       # ground truth -- never updated
        raw_content_format=canonical.raw_content_format,
        original_event_reference=canonical.original_event_reference,
        source_kind=source_kind,
        originating_query_id=originating_query_id,
        originating_execution_id=originating_execution_id,
        originating_result_id=originating_result_id,
        tags=[],
    )
    db.add(event)
    db.flush()

    # entities + coverage rows
    _index_entities(db, inv_id, event, canonical)
    _seed_coverage(db, event, canonical)
    return event


def _index_entities(db: Session, inv_id: str, event: TimelineEvent,
                    canonical: CanonicalEvent) -> None:
    for ent in extract_entities(canonical):
        existing = db.execute(
            select(Entity).where(Entity.investigation_id == inv_id,
                                 Entity.kind == ent.kind,
                                 Entity.value == ent.value)).scalar_one_or_none()
        if existing is None:
            existing = Entity(investigation_id=inv_id, kind=ent.kind,
                              value=ent.value, first_seen_event_id=event.id)
            db.add(existing)
            db.flush()
        db.add(EventEntity(event_id=event.id, entity_id=existing.id))


def _seed_coverage(db: Session, event: TimelineEvent,
                   canonical: CanonicalEvent) -> None:
    """One coverage row per applicable intent template, all initially uncovered.
    This is what 'New Events' generation reads (Part 2)."""
    for template in templates.applicable_templates(canonical):
        db.add(EventCoverage(event_id=event.id, intent_key=template.key,
                             query_id=None, executed=False, evaluated=False))


def _canonical_from_event(event: TimelineEvent) -> CanonicalEvent:
    """Rebuild a CanonicalEvent from a stored row (for coverage recomputation)."""
    from ..schemas.canonical import FileHashes, NetworkInfo
    fh = None
    if event.file_hash_md5 or event.file_hash_sha1 or event.file_hash_sha256:
        fh = FileHashes(md5=event.file_hash_md5, sha1=event.file_hash_sha1,
                        sha256=event.file_hash_sha256)
    net = NetworkInfo(**event.network) if event.network else None
    return CanonicalEvent(
        timestamp=_aware(event.timestamp),
        host=event.host, host_id=event.host_id, user=event.user,
        user_domain=event.user_domain, activity=event.activity,
        event_type=event.event_type, event_action=event.event_action,
        event_id=event.event_id, outcome=event.outcome,
        process=event.process, process_executable=event.process_executable,
        process_command_line=event.process_command_line,
        process_entity_id=event.process_entity_id,
        parent_process=event.parent_process,
        parent_process_entity_id=event.parent_process_entity_id,
        source_ip=event.source_ip, destination_ip=event.destination_ip,
        source_domain=event.source_domain,
        destination_domain=event.destination_domain,
        destination_port=event.destination_port, network=net,
        file_name=event.file_name, file_path=event.file_path, file_hash=fh,
        source_system=event.source_system,
        **{f: getattr(event, f, None) for f in ARTIFACT_FIELDS},
        raw_content=event.raw_content,
        raw_content_format=event.raw_content_format,
        extra=event.extra or {},
    )


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
