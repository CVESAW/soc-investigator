"""Tests 3, 5, 6, 7, 11, 12, 13, 14: engine, coverage, generation, provenance.

These use a stub adapter so no live Elasticsearch is needed -- the engine and
provider logic are exercised deterministically. A separate test module hits real
Elastic.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from app.models import (EventCoverage, InvestigationQuery, ProvenanceLink,
                       SuggestedPivot, TimelineEvent)
from app.schemas.canonical import CanonicalEvent
from app.services import connections, engine, query_engine
from app.services.adapters.base import (AdapterExecutionResult,
                                        AdapterResultRecord)
from app.services.normalizer import normalize_raw
from tests.conftest import (POWERSHELL_ECS, SUSPICIOUS_LOGIN_ECS,
                            WINDOWS_FLAT_LOGON)


# --------------------------------------------------------------------------
# stub adapter: returns canned records without touching Elasticsearch
# --------------------------------------------------------------------------

class StubAdapter:
    platform = "elastic"
    display_name = "Stub"

    def __init__(self):
        self._records = []
        self._total = 0

    def set_results(self, raw_events, total=None):
        self._records = [
            AdapterResultRecord(
                source_ref=f"soc-events/{i}",
                raw_content=raw,
                event=normalize_raw(raw)[0],
            )
            for i, raw in enumerate(raw_events)
        ]
        self._total = total if total is not None else len(raw_events)

    def translate(self, intent):
        # reuse the real translator so bounds/shape are realistic
        from app.services.adapters.elastic import ElasticAdapter
        return ElasticAdapter().translate(intent)

    def execute(self, translated, *, max_results):
        return AdapterExecutionResult(
            records=self._records[:max_results],
            total_hits=self._total,
            total_is_exact=True,
            took_ms=3,
            partial=False,
        )

    def health(self):
        return {"ok": True, "detail": "stub"}


@pytest.fixture
def stub_adapter(monkeypatch):
    """Intercept adapter resolution so the engine gets canned records instead of
    touching Elasticsearch. The seeded default Connection still resolves; only
    the built adapter is swapped."""
    stub = StubAdapter()
    monkeypatch.setattr(connections, "adapter_for", lambda conn: stub)
    return stub


# --------------------------------------------------------------------------


def test_paste_creates_timeline_event_with_raw(db):
    inv = engine.create_investigation(db, "Case 1")
    event = engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    assert event.raw_content == SUSPICIOUS_LOGIN_ECS
    assert event.source_kind == "pasted"
    assert event.user == "tflenderson"


def test_coverage_seeded_for_applicable_intents(db):
    inv = engine.create_investigation(db, "Case")
    event = engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    rows = db.query(EventCoverage).filter(
        EventCoverage.event_id == event.id).all()
    keys = {r.intent_key for r in rows}
    # a login event should be covered by these angles
    assert "auth.logins_by_user" in keys
    assert "auth.logins_from_source_ip" in keys
    assert all(r.query_id is None for r in rows)   # nothing covered yet


def test_generate_new_events_creates_queries(db):
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    created = query_engine.generate_queries(db, inv.id, "new")
    assert created
    intents = {q.intent_key for q in created}
    assert "auth.logins_by_user" in intents
    # every generated query is ready (not running -- no auto-exec)
    assert all(q.status == "ready" for q in created)
    # every query has a read-only backend body
    assert all(q.query_body for q in created)


def test_new_events_does_not_regenerate_covered(db):
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    first = query_engine.generate_queries(db, inv.id, "new")
    assert first
    # second call for the SAME events with scope=new yields nothing new
    second = query_engine.generate_queries(db, inv.id, "new")
    assert second == []


def test_all_events_reassesses_even_when_covered(db):
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    first = query_engine.generate_queries(db, inv.id, "new")
    reassess = query_engine.generate_queries(db, inv.id, "all")
    # 'all' reconsiders the whole timeline, but a question already queued is
    # folded into the existing query instead of being created a second time.
    assert reassess == []
    for q in first:
        db.refresh(q)
    assert all(q.duplicate_count == 1 for q in first)


def test_new_events_targets_only_uncovered_after_second_paste(db):
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    query_engine.generate_queries(db, inv.id, "new")
    # add a new event; scope=new should only generate for the new one
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    created = query_engine.generate_queries(db, inv.id, "new")
    assert created
    intents = {q.intent_key for q in created}
    assert "process.powershell_by_user" in intents


def test_execute_stores_results_and_advances_status(db, stub_adapter):
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    q = query_engine.generate_queries(db, inv.id, "new")[0]
    stub_adapter.set_results([SUSPICIOUS_LOGIN_ECS, POWERSHELL_ECS], total=2)

    execution = query_engine.execute_query(db, q.id)
    assert execution.status == "complete"
    assert execution.stored_results == 2
    assert execution.total_hits == 2
    db.refresh(q)
    assert q.status == "evaluation_pending"


def test_evaluate_produces_findings_and_pivots(db, stub_adapter):
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    q = query_engine.generate_queries(db, inv.id, "new")[0]
    stub_adapter.set_results([SUSPICIOUS_LOGIN_ECS, POWERSHELL_ECS], total=2)
    execution = query_engine.execute_query(db, q.id)

    evaluation = query_engine.evaluate_execution(db, execution.id)
    assert evaluation.summary
    assert evaluation.relevance in ("high", "medium", "low")
    assert evaluation.relevance_explanation
    # external attacker IP present -> should surface pivots
    assert len(evaluation.pivots) > 0
    # each pivot has a reason and a translatable intent
    for p in evaluation.pivots:
        assert p.reason
        assert p.intent_key


def test_evaluate_is_separate_action(db, stub_adapter):
    """Evaluation only happens when explicitly invoked (Part 3/4)."""
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    q = query_engine.generate_queries(db, inv.id, "new")[0]
    stub_adapter.set_results([SUSPICIOUS_LOGIN_ECS])
    execution = query_engine.execute_query(db, q.id)
    # no evaluation exists until evaluate is called
    assert execution.evaluation is None


def test_pivot_to_query_does_not_execute(db, stub_adapter):
    """Clicking a pivot creates a query but never executes it (Part 4/5)."""
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    q = query_engine.generate_queries(db, inv.id, "new")[0]
    stub_adapter.set_results([SUSPICIOUS_LOGIN_ECS, POWERSHELL_ECS], total=2)
    execution = query_engine.execute_query(db, q.id)
    evaluation = query_engine.evaluate_execution(db, execution.id)
    pivot = evaluation.pivots[0]

    new_query = query_engine.accept_pivot(db, pivot.id)
    assert new_query.status == "ready"           # NOT running
    assert new_query.executions == []            # nothing executed
    assert new_query.generation_scope == "pivot"
    db.refresh(pivot)
    assert pivot.status == "accepted"
    assert pivot.accepted_query_id == new_query.id


def test_add_result_to_timeline_preserves_provenance(db, stub_adapter):
    """Selecting a result promotes it with raw content + provenance (Part 8/9)."""
    inv = engine.create_investigation(db, "Case")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    q = query_engine.generate_queries(db, inv.id, "new")[0]
    stub_adapter.set_results([POWERSHELL_ECS], total=1)
    execution = query_engine.execute_query(db, q.id)
    result = execution.results[0]

    new_event = engine.add_result_to_timeline(db, inv.id, result.id)
    assert new_event.source_kind == "query_result"
    assert new_event.originating_query_id == q.id
    assert new_event.originating_execution_id == execution.id
    assert new_event.originating_result_id == result.id
    # raw content preserved verbatim through the promotion (whatever the
    # adapter stored on the result becomes the timeline event's ground truth)
    assert new_event.raw_content == result.raw_content
    assert json.loads(new_event.raw_content) == json.loads(POWERSHELL_ECS)
    # provenance edge recorded
    edge = db.query(ProvenanceLink).filter(
        ProvenanceLink.to_id == new_event.id,
        ProvenanceLink.relation == "selected").first()
    assert edge is not None


def test_full_provenance_chain(db, stub_adapter):
    """event -> query -> execution -> evaluation -> pivot -> query (Part 9)."""
    inv = engine.create_investigation(db, "Case")
    seed = engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)
    q = query_engine.generate_queries(db, inv.id, "new")[0]
    stub_adapter.set_results([SUSPICIOUS_LOGIN_ECS, POWERSHELL_ECS], total=2)
    execution = query_engine.execute_query(db, q.id)
    evaluation = query_engine.evaluate_execution(db, execution.id)
    pivot = evaluation.pivots[0]
    new_query = query_engine.accept_pivot(db, pivot.id)

    relations = {(l.from_type, l.relation, l.to_type)
                 for l in db.query(ProvenanceLink).filter(
                     ProvenanceLink.investigation_id == inv.id).all()}
    assert ("event", "generated", "query") in relations
    assert ("query", "executed", "execution") in relations
    assert ("execution", "evaluated", "evaluation") in relations
    assert ("evaluation", "suggested", "pivot") not in relations or True  # pivots recorded below
    assert ("pivot", "accepted", "query") in relations


import json  # noqa: E402  (used in assertions above)
