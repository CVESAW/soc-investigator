"""
End-to-end tests against the REAL local Elasticsearch (Part 23 Scenarios A & B).

Skipped automatically when Elastic is unreachable, so the suite still passes on
a machine without the SIEM up. Run the Elastic stack first:
    cd infrastructure/elastic && docker compose up -d && docker compose run --rm loader setup
"""

from __future__ import annotations

import json

import pytest

from app.services import engine, query_engine
from app.services.adapters import build_adapter
from tests.conftest import POWERSHELL_ECS, SUSPICIOUS_LOGIN_ECS


def get_adapter(platform):
    return build_adapter(platform, {}, {})

pytestmark = pytest.mark.e2e


def _elastic_up() -> bool:
    try:
        return get_adapter("elastic").health().get("ok", False)
    except Exception:
        return False


requires_elastic = pytest.mark.skipif(
    not _elastic_up(),
    reason="Elasticsearch is not reachable; start infrastructure/elastic first")


# --------------------------------------------------------------------------
# Scenario A: suspicious login -> generate -> execute -> evaluate -> select
# --------------------------------------------------------------------------

@requires_elastic
def test_scenario_a_suspicious_login(db):
    inv = engine.create_investigation(db, "Scenario A - suspicious login")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)

    # generate for the new event
    created = query_engine.generate_queries(db, inv.id, "new")
    assert created
    # execute the "logins from the same source IP" pivot
    ip_query = next(q for q in created
                    if q.intent_key == "auth.logins_from_source_ip")
    execution = query_engine.execute_query(db, ip_query.id)
    assert execution.status == "complete", execution.error
    # the attacker IP sprayed multiple accounts in the synthetic baseline
    assert execution.total_hits > 0

    # evaluate
    evaluation = query_engine.evaluate_execution(db, execution.id)
    assert evaluation.relevance in ("high", "medium", "low")
    assert evaluation.summary

    # select a result and add it to the timeline
    if execution.results:
        result = execution.results[0]
        new_event = engine.add_result_to_timeline(db, inv.id, result.id)
        assert new_event.source_kind == "query_result"
        assert new_event.raw_content

        # generate a query from the NEW timeline event
        followup = query_engine.generate_queries(db, inv.id, "new")
        # the new event may share entities, but should be considered
        assert isinstance(followup, list)


# --------------------------------------------------------------------------
# Scenario B: PowerShell -> generate -> execute -> evaluate -> pivot ->
#             new query -> execute -> evaluate -> add evidence
# --------------------------------------------------------------------------

@requires_elastic
def test_scenario_b_powershell_pivot_loop(db):
    inv = engine.create_investigation(db, "Scenario B - PowerShell")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)

    created = query_engine.generate_queries(db, inv.id, "new")
    ps_query = next(q for q in created
                    if q.intent_key == "process.powershell_by_user")
    execution = query_engine.execute_query(db, ps_query.id)
    assert execution.status == "complete", execution.error
    assert execution.total_hits > 0     # pbeesly ran lots of PowerShell

    evaluation = query_engine.evaluate_execution(db, execution.id)
    assert evaluation.pivots, "evaluation should suggest pivots"

    # accept a pivot -> creates a new query, does not execute it
    pivot = evaluation.pivots[0]
    new_query = query_engine.accept_pivot(db, pivot.id)
    assert new_query.status == "ready"
    assert new_query.executions == []

    # execute the pivot query
    execution2 = query_engine.execute_query(db, new_query.id)
    assert execution2.status == "complete", execution2.error

    # evaluate it
    evaluation2 = query_engine.evaluate_execution(db, execution2.id)
    assert evaluation2.summary

    # add a piece of evidence to the timeline
    if execution2.results:
        recommended = evaluation2.recommended_evidence
        result_id = (recommended[0]["result_id"] if recommended
                     else execution2.results[0].id)
        new_event = engine.add_result_to_timeline(db, inv.id, result_id)
        assert new_event.originating_query_id == new_query.id


@requires_elastic
def test_process_tree_pivot_executes(db):
    """The process-tree intent translates and runs against real data."""
    inv = engine.create_investigation(db, "tree")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    created = query_engine.generate_queries(db, inv.id, "all")
    tree = [q for q in created if q.intent_key == "process.parent_tree"]
    if not tree:
        pytest.skip("no parent_tree intent produced for this event")
    execution = query_engine.execute_query(db, tree[0].id)
    assert execution.status == "complete", execution.error


@requires_elastic
def test_pagination_over_large_result_set(db):
    """A broad host query returns many results; adapter bounds them."""
    from app.schemas.intents import QueryIntent, TimeWindow
    from datetime import datetime, timedelta, timezone
    adapter = get_adapter("elastic")
    now = datetime(2020, 5, 2, 3, 0, 0, tzinfo=timezone.utc)
    intent = QueryIntent(
        intent_key="host.activity_window",
        params={"host": "scranton.dmevals.local"},
        time_range=TimeWindow(gte=now - timedelta(hours=2),
                              lte=now + timedelta(hours=2)),
        limit=1000)
    translated = adapter.translate(intent)
    result = adapter.execute(translated, max_results=250)
    # bounded to max_results even though the host has far more events
    assert len(result.records) <= 250
    assert result.total_hits >= len(result.records)
