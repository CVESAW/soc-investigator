"""Bulk "Run + AI review" from the query queue: run only what has not run,
evaluate, then AI-review every stored row -- never re-running held results."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import connections
from app.services.adapters import AdapterError
from tests.conftest import SUSPICIOUS_LOGIN_ECS
from tests.test_launch_fixes import T0, RecordsAdapter, _ecs_hit


@pytest.fixture
def stub(monkeypatch):
    adapter = RecordsAdapter([_ecs_hit(i, T0 + timedelta(seconds=i)) for i in range(3)])
    monkeypatch.setattr(connections, "adapter_for", lambda conn: adapter)
    return adapter


def _bulk(c, ids, **extra):
    r = c.post("/api/queries/bulk", json={"query_ids": ids, "action": "review", **extra})
    assert r.status_code == 200, r.text
    return {x["id"]: x for x in r.json()["results"]}


def test_bulk_review_runs_evaluates_and_reviews(stub):
    with TestClient(app) as c:
        iid = c.post("/api/investigations", json={"title": "bulk"}).json()["id"]
        c.post(f"/api/investigations/{iid}/events", json={"raw": SUSPICIOUS_LOGIN_ECS})
        c.post(f"/api/investigations/{iid}/generate", json={"scope": "new"})
        q1, q2, q3 = [q["id"] for q in c.get(f"/api/investigations/{iid}/queries").json()[:3]]
        c.post(f"/api/queries/{q2}/execute")                 # ran, awaiting evaluation
        c.post(f"/api/queries/{q3}/reject")

        res = _bulk(c, [q1, q2, q3])

        # never run -> run, evaluate, AI-review every row
        assert res[q1]["ok"] and res[q1]["ran"] and res[q1]["evaluated"]
        assert res[q1]["reviewed"] == 3 and res[q1]["status"] == "evaluated"
        assert res[q1]["relevant_new"] + res[q1]["relevant"] + res[q1]["irrelevant"] == 3
        # already run -> held results are evaluated, not re-run
        assert res[q2]["ok"] and not res[q2]["ran"] and res[q2]["evaluated"]
        q2_body = c.get(f"/api/queries/{q2}").json()
        assert len(q2_body["executions"]) == 1 and q2_body["status"] == "evaluated"
        # rejected -> refused, untouched
        assert not res[q3]["ok"] and "rejected" in res[q3]["error"]
        assert c.get(f"/api/queries/{q3}").json()["executions"] == []

        # again, without the per-line pass: nothing left to run or evaluate
        again = _bulk(c, [q1], every_line=False)[q1]
        assert again["ok"] and not again["ran"] and not again["evaluated"]
        assert again["reviewed"] == 0
        assert len(c.get(f"/api/queries/{q1}").json()["executions"]) == 1


def test_bulk_review_reports_failed_execution(stub, monkeypatch):
    def fail(*_a, **_k):
        raise AdapterError("boom")
    monkeypatch.setattr(stub, "execute", fail)
    with TestClient(app) as c:
        iid = c.post("/api/investigations", json={"title": "fail"}).json()["id"]
        c.post(f"/api/investigations/{iid}/events", json={"raw": SUSPICIOUS_LOGIN_ECS})
        c.post(f"/api/investigations/{iid}/generate", json={"scope": "new"})
        qid = c.get(f"/api/investigations/{iid}/queries").json()[0]["id"]
        res = _bulk(c, [qid])[qid]
        assert not res["ok"] and res["ran"] and "boom" in res["error"]
        assert c.get(f"/api/queries/{qid}").json()["status"] == "failed"
