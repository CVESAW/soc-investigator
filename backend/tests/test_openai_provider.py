"""
OpenAI provider: wire-schema conversion, validation and fallback.

These tests make NO network calls. They exercise the parts that can silently
corrupt an investigation -- accepting an intent the adapter cannot translate,
inventing a result_id, or trusting a broken time window -- plus the guarantee
that a missing key degrades to the deterministic engine instead of failing.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from app.config import settings
from app.schemas.canonical import CanonicalEvent
from app.services.ai.openai_provider import (OpenAIProvider, _WireEntity,
                                             _WireEvaluation, _WireIntent,
                                             _WireKeyFinding, _WireParam,
                                             _WirePivot, _WireQueryGeneration,
                                             _WireQueryPlan,
                                             _WireRecommendedEvidence,
                                             _WireTimeRange)
from app.services.ai.provider import EvaluationContext, EventForAI, ResultForAI
from app.services.normalizer import normalize_raw
from tests.conftest import POWERSHELL_ECS

ANCHOR = datetime(2020, 5, 2, 3, 0, 0, tzinfo=timezone.utc)


def _wire_intent(key="process.powershell_by_user", *, params=(("user", "pbeesly"),),
                 gte="2020-05-02T00:00:00Z", lte="2020-05-03T00:00:00Z", limit=100):
    return _WireIntent(
        intent_key=key,
        params=[_WireParam(name=n, value=v) for n, v in params],
        time_range=_WireTimeRange(gte=gte, lte=lte),
        limit=limit,
    )


def _wire_plan(**kw):
    base = dict(title="Other PowerShell by pbeesly",
                objective="Find further PowerShell executions by this user.",
                reason="Encoded PowerShell suggests the user may be compromised.",
                intent=_wire_intent(),
                entities=[_WireEntity(kind="user", value="pbeesly")],
                source_event_ids=["evt-1"])
    base.update(kw)
    return _WireQueryPlan(**base)


@pytest.fixture
def provider(monkeypatch):
    """A provider with no API key: the conversion helpers are pure, and the
    public methods must fall back rather than call out."""
    monkeypatch.setattr(settings, "openai_api_key", "", raising=False)
    return OpenAIProvider()


# ---------------------------------------------------------------------------
# wire -> app schema conversion
# ---------------------------------------------------------------------------

def test_params_list_becomes_dict(provider):
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[_wire_plan()]), ANCHOR)
    assert len(plans) == 1
    assert plans[0].intent.params == {"user": "pbeesly"}
    assert plans[0].intent.intent_key == "process.powershell_by_user"


def test_unknown_intent_key_is_dropped(provider):
    """The model must not be able to invent an intent the adapter can't map."""
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[
            _wire_plan(intent=_wire_intent(key="totally.made.up")),
            _wire_plan(),
        ]), ANCHOR)
    assert [p.intent.intent_key for p in plans] == ["process.powershell_by_user"]


def test_wrongly_named_param_is_not_smuggled_through(provider):
    """Observed with a live model: it filed the value under a name the adapter
    does not read. Such a query must be dropped, never guessed at."""
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[
            _wire_plan(intent=_wire_intent(key="auth.logins_by_user",
                                           params=(("username", "pbeesly"),))),
        ]), ANCHOR)
    assert plans == []


def test_known_params_kept_unknown_ones_stripped(provider):
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[
            _wire_plan(intent=_wire_intent(key="process.parent_tree",
                                           params=(("entity_id", "{guid-child}"),
                                                   ("colour", "red")))),
        ]), ANCHOR)
    assert plans[0].intent.params == {"entity_id": "{guid-child}"}


def test_paramless_intent_survives(provider):
    """auth.similar_pattern_other_users legitimately takes no parameters."""
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[
            _wire_plan(intent=_wire_intent(key="auth.similar_pattern_other_users",
                                           params=(("user", "ignored"),))),
        ]), ANCHOR)
    assert len(plans) == 1
    assert plans[0].intent.params == {}


def test_generated_intents_translate_through_the_adapter(provider):
    """End of the chain: whatever survives conversion must be executable."""
    from app.services.adapters import build_adapter
    adapter = build_adapter("elastic", {}, {})

    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[
            _wire_plan(),
            _wire_plan(intent=_wire_intent(key="process.parent_tree",
                                           params=(("entity_id", "{g}"),
                                                   ("process", "powershell.exe")))),
            _wire_plan(intent=_wire_intent(key="network.events_involving_ip",
                                           params=(("ip", "45.77.65.211"),))),
        ]), ANCHOR)
    assert len(plans) == 3
    for plan in plans:
        assert adapter.translate(plan.intent).body


def test_empty_params_dropped(provider):
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[_wire_plan(intent=_wire_intent(params=()))]),
        ANCHOR)
    assert plans == []


def test_broken_time_range_falls_back_to_anchor_window(provider):
    """A bad window must not lose the query -- it gets the analyst's own
    window instead (anchored on the event, not on 'now')."""
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[
            _wire_plan(intent=_wire_intent(gte="not-a-date", lte="also-bad")),
        ]), ANCHOR)
    assert len(plans) == 1
    window = plans[0].intent.time_range
    assert window.gte < ANCHOR < window.lte


def test_inverted_time_range_falls_back(provider):
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[
            _wire_plan(intent=_wire_intent(gte="2020-05-03T00:00:00Z",
                                           lte="2020-05-02T00:00:00Z")),
        ]), ANCHOR)
    assert plans[0].intent.time_range.gte < plans[0].intent.time_range.lte


def test_absurd_limit_is_clamped(provider):
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[_wire_plan(intent=_wire_intent(limit=10**9))]),
        ANCHOR)
    assert plans[0].intent.limit == 100


def test_constraint_violating_plan_is_dropped_not_repaired(provider):
    """GeneratedQueryPlan requires title >= 3 chars; a violating item is
    discarded rather than silently patched."""
    plans = provider._to_query_plans(
        _WireQueryGeneration(queries=[_wire_plan(title="x"), _wire_plan()]), ANCHOR)
    assert len(plans) == 1


# ---------------------------------------------------------------------------
# evaluation conversion
# ---------------------------------------------------------------------------

def _ctx(result_ids=("res-1", "res-2")):
    return EvaluationContext(
        query_title="Other PowerShell by pbeesly",
        query_objective="Find further PowerShell executions.",
        query_reason="Encoded PowerShell is suspicious.",
        intent_key="process.powershell_by_user",
        intent_params={"user": "pbeesly"},
        total_hits=2, total_is_exact=True, returned=len(result_ids),
        results=[ResultForAI(result_id=rid,
                             summary={"timestamp": "2020-05-02T03:02:04Z",
                                      "user": "pbeesly"},
                             raw_excerpt="{}")
                 for rid in result_ids],
    )


def _wire_eval(**kw):
    base = dict(
        summary="Two further encoded PowerShell executions by the same user.",
        relevance="high",
        relevance_explanation="Same user, same encoded-command pattern.",
        key_findings=[_WireKeyFinding(kind="user", value="pbeesly", detail="")],
        recommended_evidence=[
            _WireRecommendedEvidence(result_id="res-1", reason="Encoded command.")],
        suggested_pivots=[
            _WirePivot(label="Investigate host activity",
                       reason="Establish what else ran on the host.",
                       intent=_wire_intent(key="host.activity_window",
                                           params=(("host", "scranton.dmevals.local"),)),
                       entities=[_WireEntity(kind="host",
                                             value="scranton.dmevals.local")])],
    )
    base.update(kw)
    return _WireEvaluation(**base)


def test_hallucinated_result_id_is_rejected(provider):
    """AI may only recommend evidence that actually exists in this execution."""
    out = provider._to_evaluation(
        _wire_eval(recommended_evidence=[
            _WireRecommendedEvidence(result_id="res-1", reason="real"),
            _WireRecommendedEvidence(result_id="does-not-exist", reason="invented"),
        ]), _ctx())
    assert [r.result_id for r in out.recommended_evidence] == ["res-1"]


def test_pivot_with_unknown_intent_is_dropped(provider):
    out = provider._to_evaluation(
        _wire_eval(suggested_pivots=[
            _WirePivot(label="Bad pivot", reason="nope",
                       intent=_wire_intent(key="nope.not.real"), entities=[]),
        ]), _ctx())
    assert out.suggested_pivots == []


def test_evaluation_round_trips_into_app_schema(provider):
    out = provider._to_evaluation(_wire_eval(), _ctx())
    assert out.relevance == "high"
    assert out.key_findings[0].kind == "user"
    assert out.suggested_pivots[0].intent.intent_key == "host.activity_window"
    assert out.suggested_pivots[0].intent.params == {"host": "scranton.dmevals.local"}


def test_pivot_window_anchors_on_result_timestamps(provider):
    """When the model omits a usable window, pivots are anchored on the
    evidence's own time, never on wall-clock now."""
    out = provider._to_evaluation(
        _wire_eval(suggested_pivots=[
            _WirePivot(label="Investigate host activity",
                       reason="Establish what else ran on the host.",
                       intent=_wire_intent(key="host.activity_window",
                                           params=(("host", "scranton"),),
                                           gte="bad", lte="bad"),
                       entities=[])]),
        _ctx())
    window = out.suggested_pivots[0].intent.time_range
    assert window.gte.year == 2020 and window.lte.year == 2020


# ---------------------------------------------------------------------------
# fallback + data minimisation
# ---------------------------------------------------------------------------

def test_no_api_key_falls_back_to_heuristic(provider):
    from app.services.templates import TEMPLATE_INDEX
    event, _ = normalize_raw(POWERSHELL_ECS)
    items = [EventForAI(id="evt-1", event=event, uncovered_intents=[])]
    out = provider.generate_queries(items, scope="all")
    assert out.queries, "must still produce queries with no key configured"
    assert all(q.intent.intent_key in TEMPLATE_INDEX for q in out.queries)


def test_describe_reports_model_and_liveness(provider):
    d = provider.describe()
    assert d["provider"] == "openai"
    assert d["live"] is False          # no key configured in this fixture
    assert d["model"] == settings.openai_model


def test_payload_never_contains_raw_content(provider):
    """Data minimisation: normalized fields only leave the machine."""
    event, _ = normalize_raw(POWERSHELL_ECS)
    payload = provider._events_payload(
        [EventForAI(id="evt-1", event=event, uncovered_intents=["x"])], "all")
    blob = json.dumps(payload)
    assert "raw_content" not in blob
    assert event.raw_content not in blob
    assert "0df38a55" in blob          # the normalized hash IS sent
    assert payload[0]["process"] == "powershell.exe"


def test_wire_schemas_are_strict_structured_output_compatible():
    """The app schemas cannot be sent to OpenAI directly (free-form dict +
    constraints). Guard that the wire schemas still can be."""
    strict = pytest.importorskip("openai.lib._pydantic")
    for model in (_WireQueryGeneration, _WireEvaluation):
        schema = strict.to_strict_json_schema(model)
        assert schema["additionalProperties"] is False
        assert set(schema["required"]) == set(schema["properties"])


def test_app_schema_would_be_rejected_by_strict_mode():
    """Documents WHY the wire schemas exist: QueryIntent.params is a free-form
    object, which strict Structured Outputs does not accept."""
    from app.schemas.ai import QueryGenerationOutput
    strict = pytest.importorskip("openai.lib._pydantic")
    schema = strict.to_strict_json_schema(QueryGenerationOutput)
    params = (schema["$defs"]["QueryIntent"]["properties"]["params"]
              if "$defs" in schema else None)
    assert params is not None
    # a map with arbitrary keys -- the thing strict mode rejects
    assert "additionalProperties" in params or params.get("type") == "object"


def test_sparse_event_payload_does_not_crash(provider):
    """A canonical event is sparse by design; the payload builder must cope
    with almost every field being None."""
    e = CanonicalEvent(timestamp=ANCHOR, raw_content="{}")
    p = provider._events_payload(
        [EventForAI(id="e", event=e, uncovered_intents=["auth.logins_by_user"])],
        "new")
    assert p[0]["event_id"] == "e"
    assert p[0]["file_hash_sha256"] is None
    assert p[0]["uncovered_intents"] == ["auth.logins_by_user"]
