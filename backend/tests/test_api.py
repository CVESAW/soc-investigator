"""API-level tests through FastAPI TestClient with the stub adapter."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import connections
from app.services.adapters.base import (AdapterExecutionResult,
                                        AdapterResultRecord)
from app.services.normalizer import normalize_raw
from tests.conftest import POWERSHELL_ECS, SUSPICIOUS_LOGIN_ECS


class StubAdapter:
    platform = "elastic"
    display_name = "Stub"

    def __init__(self):
        self._raw = [SUSPICIOUS_LOGIN_ECS, POWERSHELL_ECS]

    def translate(self, intent):
        from app.services.adapters.elastic import ElasticAdapter
        return ElasticAdapter().translate(intent)

    def execute(self, translated, *, max_results):
        records = [AdapterResultRecord(source_ref=f"soc-events/{i}",
                                       raw_content=r,
                                       event=normalize_raw(r)[0])
                   for i, r in enumerate(self._raw)]
        return AdapterExecutionResult(records=records[:max_results],
                                      total_hits=len(self._raw),
                                      total_is_exact=True, took_ms=2)

    def health(self):
        return {"ok": True, "detail": "stub"}


@pytest.fixture
def client():
    original = connections.adapter_for
    connections.adapter_for = lambda conn: StubAdapter()
    try:
        with TestClient(app) as c:
            yield c
    finally:
        connections.adapter_for = original


def test_full_loop_through_api(client):
    # create investigation
    r = client.post("/api/investigations",
                    json={"title": "API case"})
    assert r.status_code == 201
    inv_id = r.json()["id"]

    # paste event
    r = client.post(f"/api/investigations/{inv_id}/events",
                    json={"raw": SUSPICIOUS_LOGIN_ECS})
    assert r.status_code == 201
    event = r.json()
    assert event["raw_content"] == SUSPICIOUS_LOGIN_ECS   # raw preserved
    assert event["user"] == "tflenderson"

    # timeline shows it
    r = client.get(f"/api/investigations/{inv_id}/timeline")
    assert len(r.json()) == 1

    # generate new-events queries
    r = client.post(f"/api/investigations/{inv_id}/generate",
                    json={"scope": "new"})
    assert r.status_code == 200
    queries = r.json()["created"]
    assert queries
    # read-only backend query is exposed
    assert queries[0]["query_body"]
    q = next(x for x in queries if x["intent_key"] == "auth.logins_from_source_ip")

    # execute
    r = client.post(f"/api/queries/{q['id']}/execute")
    assert r.status_code == 200
    exec_id = r.json()["execution"]["id"]

    # results are paginated
    r = client.get(f"/api/executions/{exec_id}/results?page=1&page_size=1")
    body = r.json()
    assert body["returned"] == 1
    assert body["stored_total"] == 2

    # evaluate
    r = client.post(f"/api/executions/{exec_id}/evaluate")
    assert r.status_code == 200
    evaluation = r.json()
    assert evaluation["relevance"] in ("high", "medium", "low")
    assert evaluation["suggested_pivots"]

    # accept a pivot -> new ready query, not executed
    pivot = evaluation["suggested_pivots"][0]
    r = client.post(f"/api/pivots/{pivot['id']}/accept")
    assert r.status_code == 200
    new_q = r.json()
    assert new_q["status"] == "ready"
    assert new_q["executions"] == []

    # add a result to the timeline
    r = client.get(f"/api/executions/{exec_id}/results")
    result_id = r.json()["results"][0]["id"]
    r = client.post(f"/api/investigations/{inv_id}/timeline/add-results",
                    json={"result_ids": [result_id]})
    assert r.status_code == 201
    assert r.json()["count"] == 1

    # timeline now has 2 events; the added one has provenance
    r = client.get(f"/api/investigations/{inv_id}/timeline")
    assert len(r.json()) == 2
    added = next(e for e in r.json() if e["source_kind"] == "query_result")
    assert added["originating_query_id"] == q["id"]

    # provenance endpoint returns the chain
    r = client.get(f"/api/investigations/{inv_id}/provenance")
    relations = {(l["from_type"], l["relation"], l["to_type"]) for l in r.json()}
    assert ("event", "generated", "query") in relations
    assert ("execution", "selected", "event") in relations


def test_analyst_note_not_overwritten_by_ai(client):
    r = client.post("/api/investigations", json={"title": "notes"})
    inv_id = r.json()["id"]
    r = client.post(f"/api/investigations/{inv_id}/events",
                    json={"raw": SUSPICIOUS_LOGIN_ECS})
    event_id = r.json()["id"]

    # set an analyst note
    r = client.put(f"/api/investigations/{inv_id}/events/{event_id}/notes",
                   json={"text": "I think this is the attacker."})
    assert r.status_code == 200
    assert r.json()["analyst_notes"] == "I think this is the attacker."

    # ai_context is a separate field, empty
    r = client.get(f"/api/investigations/{inv_id}/events/{event_id}")
    assert r.json()["analyst_notes"] == "I think this is the attacker."
    assert r.json()["ai_context"] in (None, "")


def test_bad_json_returns_422(client):
    r = client.post("/api/investigations", json={"title": "x"})
    inv_id = r.json()["id"]
    r = client.post(f"/api/investigations/{inv_id}/events",
                    json={"raw": "not json"})
    assert r.status_code == 422


def test_generate_all_scope_indicated(client):
    r = client.post("/api/investigations", json={"title": "x"})
    inv_id = r.json()["id"]
    client.post(f"/api/investigations/{inv_id}/events",
                json={"raw": POWERSHELL_ECS})
    r = client.post(f"/api/investigations/{inv_id}/generate",
                    json={"scope": "all"})
    assert r.json()["scope"] == "all"
