"""
Domain model (Part 14).

First-class entities with real relationships. Raw security events are stored as
JSON *content* (raw_content on TimelineEvent / QueryResult) but the application
domain — investigations, queries, executions, evaluations, pivots, provenance —
is fully structured.

Trust boundaries encoded in the schema (Part 16 / 17):
  * TimelineEvent.raw_content is written once at creation and never updated.
  * analyst_notes and ai_context are separate columns; AI code paths must only
    ever write ai_context; note endpoints only write analyst notes.
  * Every AI-derived value lives in a column or table whose name makes the
    origin unambiguous (ai_context, Evaluation.*, SuggestedPivot.*).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Integer,
                        String, Text, UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# 1. Investigation
# ---------------------------------------------------------------------------

class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="open")
    # open | contained | closed
    # -- analyst disposition (the case outcome; analyst-written only) --
    hypothesis: Mapped[str] = mapped_column(Text, default="")
    disposition: Mapped[str] = mapped_column(String(30), default="undetermined")
    # undetermined | true_positive | false_positive | benign
    severity: Mapped[str] = mapped_column(String(20), default="unknown")
    # unknown | low | medium | high | critical
    confidence: Mapped[str | None] = mapped_column(String(20))  # low|medium|high
    root_cause: Mapped[str] = mapped_column(Text, default="")
    first_malicious_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_malicious_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Data source this investigation queries. Null -> the default connection is
    # resolved at execution time (keeps older rows working).
    connection_id: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    events: Mapped[list["TimelineEvent"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    queries: Mapped[list["InvestigationQuery"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")


# ---------------------------------------------------------------------------
# 2. Timeline Event  (canonical normalized event, Part 7)
# ---------------------------------------------------------------------------

class TimelineEvent(Base):
    __tablename__ = "timeline_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)

    # -- canonical normalized fields (sparse; only timestamp is required) --
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    timestamp_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    timestamp_inferred: Mapped[bool] = mapped_column(Boolean, default=False)

    host: Mapped[str | None] = mapped_column(String(300), index=True)
    host_id: Mapped[str | None] = mapped_column(String(100))
    user: Mapped[str | None] = mapped_column(String(200), index=True)
    user_domain: Mapped[str | None] = mapped_column(String(200))

    activity: Mapped[str | None] = mapped_column(String(500))     # human summary line
    event_type: Mapped[str | None] = mapped_column(String(100), index=True)  # category
    event_action: Mapped[str | None] = mapped_column(String(200))
    event_id: Mapped[str | None] = mapped_column(String(50))      # source event code

    process: Mapped[str | None] = mapped_column(String(300))
    process_executable: Mapped[str | None] = mapped_column(Text)
    process_command_line: Mapped[str | None] = mapped_column(Text)
    process_entity_id: Mapped[str | None] = mapped_column(String(100))
    parent_process: Mapped[str | None] = mapped_column(String(300))
    parent_process_entity_id: Mapped[str | None] = mapped_column(String(100))

    source_system: Mapped[str | None] = mapped_column(String(100))  # e.g. windows.sysmon
    source_ip: Mapped[str | None] = mapped_column(String(60), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(60))
    source_domain: Mapped[str | None] = mapped_column(String(300))
    destination_domain: Mapped[str | None] = mapped_column(String(300))
    destination_port: Mapped[int | None] = mapped_column(Integer)

    file_name: Mapped[str | None] = mapped_column(String(300))
    file_path: Mapped[str | None] = mapped_column(Text)
    file_hash_md5: Mapped[str | None] = mapped_column(String(64))
    file_hash_sha1: Mapped[str | None] = mapped_column(String(64))
    file_hash_sha256: Mapped[str | None] = mapped_column(String(80))
    network: Mapped[dict | None] = mapped_column(JSON)            # transport, ports, dns

    outcome: Mapped[str | None] = mapped_column(String(30))       # success|failure

    # -- typed Windows artifacts (persistence / lateral / session linkage) --
    logon_type: Mapped[str | None] = mapped_column(String(40))
    logon_id: Mapped[str | None] = mapped_column(String(40), index=True)
    target_process: Mapped[str | None] = mapped_column(String(300))
    granted_access: Mapped[str | None] = mapped_column(String(40))
    registry_path: Mapped[str | None] = mapped_column(Text)
    registry_value: Mapped[str | None] = mapped_column(Text)
    service_name: Mapped[str | None] = mapped_column(String(300))
    task_name: Mapped[str | None] = mapped_column(String(300))
    script_block_text: Mapped[str | None] = mapped_column(Text)
    pipe_name: Mapped[str | None] = mapped_column(String(300))

    extra: Mapped[dict | None] = mapped_column(JSON)              # normalized leftovers

    # -- trust-separated annotation layers (Part 17) --
    analyst_notes: Mapped[str] = mapped_column(Text, default="")       # analyst ONLY
    ai_context: Mapped[str | None] = mapped_column(Text)               # AI ONLY
    confidence: Mapped[float | None] = mapped_column(Float)            # AI-assessed
    relevance: Mapped[str | None] = mapped_column(String(20))          # AI-assessed
    tags: Mapped[list | None] = mapped_column(JSON, default=list)
    is_key: Mapped[bool] = mapped_column(Boolean, default=False)   # analyst-marked

    # -- ground truth + provenance (Part 7 / 9) --
    raw_content: Mapped[str] = mapped_column(Text)                # NEVER updated
    raw_content_format: Mapped[str] = mapped_column(String(20), default="json")
    original_event_reference: Mapped[str | None] = mapped_column(String(500))
    source_kind: Mapped[str] = mapped_column(String(30), default="pasted")
    # "pasted" | "query_result"
    originating_query_id: Mapped[str | None] = mapped_column(
        ForeignKey("investigation_queries.id", ondelete="SET NULL"))
    originating_execution_id: Mapped[str | None] = mapped_column(String(32))
    originating_result_id: Mapped[str | None] = mapped_column(String(32))

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    investigation: Mapped[Investigation] = relationship(back_populates="events")
    notes: Mapped[list["AnalystNote"]] = relationship(
        back_populates="event", cascade="all, delete-orphan")
    coverage: Mapped[list["EventCoverage"]] = relationship(
        back_populates="event", cascade="all, delete-orphan")


# ---------------------------------------------------------------------------
# 3. Investigation Query  (Part 3)
# ---------------------------------------------------------------------------

QUERY_STATUSES = ("suggested", "ready", "running", "complete",
                  "evaluation_pending", "evaluated", "failed", "rejected")


class InvestigationQuery(Base):
    __tablename__ = "investigation_queries"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)

    title: Mapped[str] = mapped_column(String(300))
    objective: Mapped[str] = mapped_column(Text)                  # investigation objective
    reason: Mapped[str] = mapped_column(Text)                     # why it was generated
    generation_scope: Mapped[str] = mapped_column(String(20))     # new|all|pivot|manual
    generated_by: Mapped[str] = mapped_column(String(30))         # heuristic|anthropic|analyst

    # logical intent (SIEM-agnostic) + the adapter's translation of it
    intent_key: Mapped[str] = mapped_column(String(100), index=True)
    intent_params: Mapped[dict] = mapped_column(JSON)
    time_range_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    time_range_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    data_source: Mapped[str] = mapped_column(String(30), default="elastic")
    query_language: Mapped[str] = mapped_column(String(50), default="Elasticsearch Query DSL")
    query_body: Mapped[dict] = mapped_column(JSON)                # read-only in the UI
    entities: Mapped[list] = mapped_column(JSON, default=list)    # [{type, value}]

    status: Mapped[str] = mapped_column(String(30), default="ready")
    # Identity of the investigative question (intent + normalized params). Two
    # queries with the same fingerprint and overlapping windows ask the same
    # thing; generation folds the second into the first (duplicate_count).
    fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0)
    priority: Mapped[float] = mapped_column(Float, default=0.0)
    priority_reasons: Mapped[list] = mapped_column(JSON, default=list)
    question_key: Mapped[str | None] = mapped_column(String(40))
    # Time of the event that motivated the query; retrieval centres on it.
    anchor_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Plain reference (not a hard FK) to avoid a query<->pivot cyclic dependency:
    # a query may originate from a pivot, and a pivot originates from a query.
    source_pivot_id: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    investigation: Mapped[Investigation] = relationship(back_populates="queries")
    source_events: Mapped[list["QuerySourceEvent"]] = relationship(
        back_populates="query", cascade="all, delete-orphan")
    executions: Mapped[list["QueryExecution"]] = relationship(
        back_populates="query", cascade="all, delete-orphan")


class QuerySourceEvent(Base):
    """Which timeline event(s) caused this query to be generated (Part 9)."""
    __tablename__ = "query_source_events"
    __table_args__ = (UniqueConstraint("query_id", "event_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    query_id: Mapped[str] = mapped_column(
        ForeignKey("investigation_queries.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("timeline_events.id", ondelete="CASCADE"), index=True)

    query: Mapped[InvestigationQuery] = relationship(back_populates="source_events")


# ---------------------------------------------------------------------------
# 4. Query Execution + 5. Query Result
# ---------------------------------------------------------------------------

class QueryExecution(Base):
    __tablename__ = "query_executions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    query_id: Mapped[str] = mapped_column(
        ForeignKey("investigation_queries.id", ondelete="CASCADE"), index=True)

    status: Mapped[str] = mapped_column(String(20), default="running")
    # running | complete | failed
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    took_ms: Mapped[int | None] = mapped_column(Integer)
    total_hits: Mapped[int | None] = mapped_column(Integer)
    total_is_exact: Mapped[bool] = mapped_column(Boolean, default=True)
    stored_results: Mapped[int] = mapped_column(Integer, default=0)
    partial: Mapped[bool] = mapped_column(Boolean, default=False)   # timed_out/shard fail
    error: Mapped[str | None] = mapped_column(Text)
    executed_query: Mapped[dict | None] = mapped_column(JSON)       # audit: DSL as sent
    # complete | truncated | partial | failed | empty -- how much of the answer
    # we actually hold. Silence must never be mistaken for a negative.
    completeness: Mapped[str | None] = mapped_column(String(20))
    anchor_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    facets: Mapped[dict | None] = mapped_column(JSON)   # backend counts over ALL hits

    query: Mapped[InvestigationQuery] = relationship(back_populates="executions")
    results: Mapped[list["QueryResult"]] = relationship(
        back_populates="execution", cascade="all, delete-orphan")
    evaluation: Mapped["Evaluation | None"] = relationship(
        back_populates="execution", uselist=False, cascade="all, delete-orphan")


class QueryResult(Base):
    """One result record from an execution. Kept separate from the timeline
    until the analyst explicitly selects it (Part 8)."""
    __tablename__ = "query_results"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    execution_id: Mapped[str] = mapped_column(
        ForeignKey("query_executions.id", ondelete="CASCADE"), index=True)
    seq: Mapped[int] = mapped_column(Integer)                     # stable ordering
    source_ref: Mapped[str | None] = mapped_column(String(500))   # es index/_id
    timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    summary: Mapped[dict] = mapped_column(JSON)                   # normalized preview fields
    raw_content: Mapped[str] = mapped_column(Text)                # original event, verbatim
    # The adapter's full normalized form, so promotion copies exactly the row
    # the analyst approved instead of re-normalizing the raw text.
    canonical: Mapped[dict | None] = mapped_column(JSON)
    added_event_id: Mapped[str | None] = mapped_column(String(32))  # set when promoted
    # Per-row evaluation verdict: relevant | relevant_new | irrelevant | None.
    # Set automatically on evaluation; overridable by the analyst.
    verdict: Mapped[str | None] = mapped_column(String(20))

    execution: Mapped[QueryExecution] = relationship(back_populates="results")


# ---------------------------------------------------------------------------
# 6. Evaluation + 7. Suggested Pivot  (Part 4)
# ---------------------------------------------------------------------------

class Evaluation(Base):
    __tablename__ = "evaluations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    execution_id: Mapped[str] = mapped_column(
        ForeignKey("query_executions.id", ondelete="CASCADE"), unique=True)
    evaluated_by: Mapped[str] = mapped_column(String(60))         # heuristic|anthropic
    via: Mapped[str | None] = mapped_column(String(30))           # provider that answered
    fallback_reason: Mapped[str | None] = mapped_column(Text)     # LLM failed -> rules
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    summary: Mapped[str] = mapped_column(Text)
    relevance: Mapped[str] = mapped_column(String(20))            # high|medium|low
    relevance_explanation: Mapped[str] = mapped_column(Text)
    key_findings: Mapped[list] = mapped_column(JSON, default=list)
    # [{kind, value, detail}]
    recommended_evidence: Mapped[list] = mapped_column(JSON, default=list)
    # [{result_id, reason}]

    execution: Mapped[QueryExecution] = relationship(back_populates="evaluation")
    pivots: Mapped[list["SuggestedPivot"]] = relationship(
        back_populates="evaluation", cascade="all, delete-orphan")


class SuggestedPivot(Base):
    __tablename__ = "suggested_pivots"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    evaluation_id: Mapped[str] = mapped_column(
        ForeignKey("evaluations.id", ondelete="CASCADE"), index=True)
    label: Mapped[str] = mapped_column(String(300))               # actionable text
    reason: Mapped[str] = mapped_column(Text)                     # WHY it was suggested
    intent_key: Mapped[str] = mapped_column(String(100))
    intent_params: Mapped[dict] = mapped_column(JSON)
    entities: Mapped[list] = mapped_column(JSON, default=list)
    time_range_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    time_range_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="suggested")
    # suggested | accepted | dismissed
    accepted_query_id: Mapped[str | None] = mapped_column(String(32))

    evaluation: Mapped[Evaluation] = relationship(back_populates="pivots")


# ---------------------------------------------------------------------------
# 8. Entity
# ---------------------------------------------------------------------------

class Entity(Base):
    """Distinct investigative entity observed in an investigation."""
    __tablename__ = "entities"
    __table_args__ = (UniqueConstraint("investigation_id", "kind", "value"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(30))    # user|host|ip|hash|process|domain
    value: Mapped[str] = mapped_column(String(500))
    first_seen_event_id: Mapped[str | None] = mapped_column(String(32))
    # Scope board (analyst-set): unchecked | suspected | compromised | cleared
    scope_status: Mapped[str] = mapped_column(String(20), default="unchecked")
    scope_note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EventEntity(Base):
    """Which entities appear on which timeline events."""
    __tablename__ = "event_entities"
    __table_args__ = (UniqueConstraint("event_id", "entity_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("timeline_events.id", ondelete="CASCADE"), index=True)
    entity_id: Mapped[str] = mapped_column(
        ForeignKey("entities.id", ondelete="CASCADE"), index=True)


# ---------------------------------------------------------------------------
# 9. Provenance relationship  (Part 9)
# ---------------------------------------------------------------------------

class ProvenanceLink(Base):
    """
    Generic directed edge in the provenance graph:
      event --generated--> query --executed--> execution --evaluated--> evaluation
      evaluation --suggested--> pivot --accepted--> query
      execution --selected--> event (result promoted to the timeline)
    """
    __tablename__ = "provenance_links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(String(32), index=True)
    from_type: Mapped[str] = mapped_column(String(30))
    from_id: Mapped[str] = mapped_column(String(32), index=True)
    relation: Mapped[str] = mapped_column(String(30))
    to_type: Mapped[str] = mapped_column(String(30))
    to_id: Mapped[str] = mapped_column(String(32), index=True)
    actor: Mapped[str | None] = mapped_column(String(20))   # analyst | automation
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------------------
# 10. Analyst Note  (Part 17 -- distinct from ai_context by construction)
# ---------------------------------------------------------------------------

class AnalystNote(Base):
    __tablename__ = "analyst_notes"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("timeline_events.id", ondelete="CASCADE"), index=True)
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    event: Mapped[TimelineEvent] = relationship(back_populates="notes")


# ---------------------------------------------------------------------------
# Coverage tracking  (Part 2 -- what "new events" means)
# ---------------------------------------------------------------------------

class Connection(Base):
    """A configured SIEM/EDR data source instance. Non-secret configuration is
    stored as JSON; credentials live encrypted in secret_enc (never serialized
    to the browser). One connection is the default for new investigations."""
    __tablename__ = "connections"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200))
    platform: Mapped[str] = mapped_column(String(30))
    # elastic | wazuh | splunk | crowdstrike | sentinelone
    config: Mapped[dict] = mapped_column(JSON, default=dict)   # non-secret
    secret_enc: Mapped[str | None] = mapped_column(Text)       # encrypted blob
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    managed_by_env: Mapped[bool] = mapped_column(Boolean, default=False)

    last_test_ok: Mapped[bool | None] = mapped_column(Boolean)
    last_test_detail: Mapped[str | None] = mapped_column(Text)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AppSetting(Base):
    """Key/value overlay for editable application settings (AI provider, query
    execution bounds, investigation defaults). Env values are the defaults;
    a row here overrides one of them at runtime."""
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON)   # {"v": <any>} wrapper
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class EventCoverage(Base):
    """
    One row per (timeline event, applicable intent). Tracks how far each
    investigative angle on each event has progressed. 'New Events' generation
    targets rows with query_id IS NULL -- intents that apply to the event but
    have never had a query generated. Recency is irrelevant by design.
    """
    __tablename__ = "event_coverage"
    __table_args__ = (UniqueConstraint("event_id", "intent_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("timeline_events.id", ondelete="CASCADE"), index=True)
    intent_key: Mapped[str] = mapped_column(String(100))
    query_id: Mapped[str | None] = mapped_column(String(32))      # generated
    executed: Mapped[bool] = mapped_column(Boolean, default=False)
    evaluated: Mapped[bool] = mapped_column(Boolean, default=False)

    event: Mapped[TimelineEvent] = relationship(back_populates="coverage")


# ---------------------------------------------------------------------------
# Incident questions + containment actions (case management)
# ---------------------------------------------------------------------------

class InvestigationQuestion(Base):
    """One incident question the investigation must answer (DFIQ-style).
    Status and answer are analyst-written; query counts are derived."""
    __tablename__ = "investigation_questions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(String(40))          # builtin key or "custom"
    text: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="unknown")
    # unknown | partial | answered | not_applicable
    answer: Mapped[str] = mapped_column(Text, default="")
    evidence_event_ids: Mapped[list] = mapped_column(JSON, default=list)
    sort: Mapped[int] = mapped_column(Integer, default=0)
    builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ContainmentAction(Base):
    """A response action handed off from the investigation. Tracked here,
    never executed by this tool."""
    __tablename__ = "containment_actions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(30))
    target: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(20), default="planned")
    # planned | in_progress | done | not_needed
    owner: Mapped[str] = mapped_column(String(200), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)
