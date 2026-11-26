"""Regression tests for the soft-launch fixes: faithful promotion, one row per
source document, question-level de-duplication, anchored retrieval and
completeness, grounded pivots, honest fallback labelling, typed Windows
artifacts, persistence intents, the close gate, and IoC roles."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.models import InvestigationQuery, QueryResult, TimelineEvent
from app.schemas.ai import EntityRef, PivotSuggestion
from app.schemas.intents import QueryIntent, TimeWindow
from app.services import (casework, connections, engine, export, query_engine,
                          queue, templates)
from app.services.adapters.base import AdapterExecutionResult, AdapterResultRecord
from app.services.adapters.elastic import ElasticAdapter, _prefer_ipv4
from app.services.ai.heuristic import HeuristicProvider
from app.services.normalizer import normalize_es_hit, normalize_raw
from tests.conftest import POWERSHELL_ECS, SUSPICIOUS_LOGIN_ECS

T0 = datetime(2020, 5, 2, 3, 0, 0, tzinfo=timezone.utc)


def _ecs_hit(i: int, ts: datetime, **over) -> dict:
    """A SIEM hit whose event.original is a FLAT source record -- the shape
    that made re-normalization at promotion time lose the ECS fields."""
    src = {
        "@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "event": {"category": ["process"], "type": ["access"],
                  "action": "process-accessed", "code": "10",
                  "dataset": "windows.sysmon_operational",
                  "original": json.dumps({"Channel": "x", "EventID": 10})},
        "host": {"name": "utica.dmevals.local"},
        "process": {"name": "svchost.exe", "entity_id": "{src-guid}"},
        "winlog": {"event_data": {"TargetImage": "C:\\Windows\\System32\\lsass.exe",
                                  "GrantedAccess": "0x1010"}},
    }
    src.update(over)
    return {"_index": "soc-events-x", "_id": f"doc{i}", "_source": src}


class RecordsAdapter:
    """Stub adapter returning prepared records (ECS hits)."""
    platform = "elastic"
    display_name = "stub"

    def __init__(self, hits, total=None, partial=False):
        self.hits, self.total, self.partial = hits, total, partial
        self.anchors = []

    def translate(self, intent):
        return ElasticAdapter().translate(intent)

    def execute(self, translated, *, max_results, anchor=None):
        self.anchors.append(anchor)
        recs = []
        for h in self.hits[:max_results]:
            ev = normalize_es_hit(h)
            recs.append(AdapterResultRecord(
                source_ref=f"{h['_index']}/{h['_id']}",
                raw_content=ev.raw_content, event=ev))
        return AdapterExecutionResult(
            records=recs, total_hits=self.total if self.total is not None
            else len(self.hits), total_is_exact=True, took_ms=1,
            partial=self.partial)

    def health(self):
        return {"ok": True, "detail": "stub"}


@pytest.fixture
def stub(monkeypatch):
    holder = {"adapter": RecordsAdapter([_ecs_hit(0, T0)])}
    monkeypatch.setattr(connections, "adapter_for",
                        lambda conn: holder["adapter"])
    return holder


def _run_one(db, inv, intent_key="host.activity_window"):
    q = (db.query(InvestigationQuery)
         .filter(InvestigationQuery.investigation_id == inv.id,
                 InvestigationQuery.intent_key == intent_key).first())
    return q, query_engine.execute_query(db, q.id)


# ---------------------------------------------------------------- Tier 0

def test_promotion_copies_the_reviewed_row_not_a_renormalized_one(db, stub):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    query_engine.generate_queries(db, inv.id, "new")
    _q, ex = _run_one(db, inv)
    result = db.query(QueryResult).filter(QueryResult.execution_id == ex.id).one()
    event = engine.add_result_to_timeline(db, inv.id, result.id)
    assert event.process == "svchost.exe"
    assert event.target_process == "lsass.exe"
    assert event.granted_access == "0x1010"
    assert "lsass.exe" in event.activity
    assert event.raw_content == result.raw_content     # ground truth preserved


def test_one_timeline_row_per_source_document(db, stub):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    query_engine.generate_queries(db, inv.id, "new")
    qs = (db.query(InvestigationQuery)
          .filter(InvestigationQuery.investigation_id == inv.id).limit(2).all())
    ids = set()
    for q in qs:
        ex = query_engine.execute_query(db, q.id)
        r = db.query(QueryResult).filter(QueryResult.execution_id == ex.id).one()
        ids.add(engine.add_result_to_timeline(db, inv.id, r.id).id)
    assert len(ids) == 1
    assert db.query(TimelineEvent).filter(
        TimelineEvent.investigation_id == inv.id).count() == 2   # seed + 1


def test_anchor_passed_and_truncation_labelled(db, stub):
    stub["adapter"] = RecordsAdapter([_ecs_hit(0, T0)], total=131119)
    inv = engine.create_investigation(db, "c")
    seed = engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    query_engine.generate_queries(db, inv.id, "new")
    q, ex = _run_one(db, inv)
    assert stub["adapter"].anchors[-1] == engine._aware(seed.timestamp)
    assert ex.completeness == "truncated"
    note = query_engine.completeness_note(ex)
    assert "TRUNCATED" in note and "nearest the triggering event" in note


def test_partial_empty_search_is_not_a_negative(db, stub):
    stub["adapter"] = RecordsAdapter([], total=0, partial=True)
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    query_engine.generate_queries(db, inv.id, "new")
    _q, ex = _run_one(db, inv)
    assert ex.completeness == "partial"
    ev = query_engine.evaluate_execution(db, ex.id)
    assert "NOT evidence" in ev.summary


def test_elastic_anchored_retrieval_takes_rows_around_the_anchor(monkeypatch):
    """Fake ES: 100 docs one minute apart; cap 10; anchor at doc 50."""
    docs = [_ecs_hit(i, T0 + timedelta(minutes=i)) for i in range(100)]
    for d in docs:
        d["sort"] = [d["_source"]["@timestamp"], d["_id"]]

    def fake_request(self, method, path, body=None):
        hits = docs
        for f in body["query"]["bool"]["filter"]:
            rng = f.get("range", {}).get("@timestamp")
            if rng and "lte" in rng and "gte" not in rng:
                hits = [h for h in hits if h["_source"]["@timestamp"] <= rng["lte"]]
            if rng and "gt" in rng:
                hits = [h for h in hits if h["_source"]["@timestamp"] > rng["gt"]]
        desc = body["sort"][0]["@timestamp"] == "desc"
        hits = sorted(hits, key=lambda h: h["sort"], reverse=desc)
        if "search_after" in body:
            sa = body["search_after"]
            hits = [h for h in hits if (h["sort"] < sa if desc else h["sort"] > sa)]
        return {"hits": {"total": {"value": len(docs), "relation": "eq"},
                         "hits": hits[:body["size"]]},
                "aggregations": {"host": {"buckets": [
                    {"key": "utica.dmevals.local", "doc_count": 100}]}}}

    monkeypatch.setattr(ElasticAdapter, "_request", fake_request)
    a = ElasticAdapter({"url": "http://localhost:9200"})
    assert a.base_url == "http://127.0.0.1:9200"
    intent = QueryIntent(intent_key="host.activity_window",
                         params={"host": "utica.dmevals.local"},
                         time_range=TimeWindow(gte=T0, lte=T0 + timedelta(hours=2)),
                         limit=10)
    res = a.execute(a.translate(intent), max_results=10,
                    anchor=T0 + timedelta(minutes=50))
    minutes = [int((r.event.timestamp - T0).total_seconds() // 60) for r in res.records]
    assert minutes == list(range(46, 56))
    assert res.strategy == "anchored"
    assert res.facets["host"][0]["count"] == 100


def test_prefer_ipv4():
    assert _prefer_ipv4("https://localhost:9200/x") == "https://127.0.0.1:9200/x"
    assert _prefer_ipv4("http://es.corp:9200") == "http://es.corp:9200"


def test_placeholder_params_rejected():
    assert templates.invalid_param("ip", "unknown_from_current_results")
    assert templates.invalid_param("user", "<user>")
    assert templates.invalid_param("hash", "abc")
    assert templates.invalid_param("entity_id", "{unknown}")
    assert templates.invalid_param("user", "pbeesly") is None
    assert templates.invalid_param("logon_id", "0x3731f3") is None


def test_ungrounded_pivot_is_dropped(db, stub):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    query_engine.generate_queries(db, inv.id, "new")
    q, _ex = _run_one(db, inv)
    case = casework.case_context(db, inv.id)
    # a window far from anything queued, so only grounding decides
    win = TimeWindow(gte=T0 + timedelta(days=10), lte=T0 + timedelta(days=10, hours=1))

    def pv(params):
        return PivotSuggestion(label="Investigate x", reason="because",
                               intent=QueryIntent(intent_key="auth.logins_by_user",
                                                  params=params, time_range=win),
                               entities=[EntityRef(kind="user", value="x")])

    results = db.query(QueryResult).all()
    known = query_engine._known_values(db, q, results)
    assert not query_engine._pivot_admissible(
        db, q, pv({"user": "ghostuser"}), known, case, set())
    assert query_engine._pivot_admissible(
        db, q, pv({"user": "pbeesly"}), known, case, set())


def test_fallback_is_labelled(db, stub, monkeypatch):
    from app.services.ai import openai_provider
    prov = openai_provider.OpenAIProvider()
    prov._client = None                      # no key -> rule engine answers
    monkeypatch.setattr(query_engine, "get_provider", lambda: prov)
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    created = query_engine.generate_queries(db, inv.id, "new")
    assert created and all(q.generated_by == "heuristic (fallback from openai)"
                           for q in created)
    _q, ex = _run_one(db, inv)
    ev = query_engine.evaluate_execution(db, ex.id)
    assert ev.via == "heuristic" and "not configured" in ev.fallback_reason


# ---------------------------------------------------------------- Tier 1

def test_fingerprint_dedup_across_events(db, stub):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    first = query_engine.generate_queries(db, inv.id, "new")
    # a second event on the same host/user minutes later
    later = json.loads(POWERSHELL_ECS)
    later["@timestamp"] = "2020-05-02T03:05:00.000Z"
    later["process"]["entity_id"] = "{guid-other}"
    later["process"]["command_line"] = "powershell.exe -NoP -Enc QQBCAEMA"
    engine.add_pasted_event(db, inv.id, json.dumps(later))
    second = query_engine.generate_queries(db, inv.id, "new")
    host_q = [q for q in first + second if q.intent_key == "host.activity_window"]
    assert len(host_q) == 1
    db.refresh(host_q[0])
    assert host_q[0].duplicate_count == 1
    assert len(host_q[0].source_events) == 2


def test_rejected_question_not_regenerated(db, stub):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    created = query_engine.generate_queries(db, inv.id, "new")
    victim = created[0]
    query_engine.reject_query(db, victim.id)
    again = query_engine.generate_queries(db, inv.id, "all")
    assert not [q for q in again if q.fingerprint == victim.fingerprint]


def test_priority_prefers_open_attack_questions(db, stub):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    created = {q.intent_key: q for q in query_engine.generate_queries(db, inv.id, "new")}
    assert created["persistence.services_on_host"].priority > \
        created["host.activity_window"].priority
    assert created["persistence.services_on_host"].question_key == "persistence"


# ---------------------------------------------------------------- Tier 2

def test_case_brief_lists_run_queries_and_questions(db, stub):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)
    query_engine.generate_queries(db, inv.id, "new")
    _run_one(db, inv)
    brief = casework.case_context(db, inv.id).text
    assert "Queries already run" in brief and "host.activity_window" in brief
    assert "Did the attacker establish persistence" in brief


def test_close_gate(db):
    inv = engine.create_investigation(db, "c")
    unmet = casework.close_check(db, inv)
    assert any("disposition" in u for u in unmet)
    inv.disposition, inv.root_cause = "false_positive", "admin script"
    assert casework.close_check(db, inv) == []
    inv.disposition = "true_positive"
    assert any("question" in u for u in casework.close_check(db, inv))


def test_case_api_roundtrip(stub):
    with TestClient(app) as c:
        inv = c.post("/api/investigations", json={"title": "API"}).json()
        iid = inv["id"]
        assert inv["disposition"] == "undetermined"
        qs = c.get(f"/api/investigations/{iid}/questions").json()
        assert len(qs) == 10
        r = c.patch(f"/api/questions/{qs[0]['id']}",
                    json={"status": "answered", "answer": "phishing"})
        assert r.json()["status"] == "answered"
        r = c.patch(f"/api/investigations/{iid}", json={"status": "closed"})
        assert r.status_code == 409 and "Cannot close" in r.json()["detail"]
        ev = c.post(f"/api/investigations/{iid}/events",
                    json={"raw": SUSPICIOUS_LOGIN_ECS}).json()
        assert c.put(f"/api/investigations/{iid}/events/{ev['id']}/key",
                     json={"is_key": True}).json()["is_key"] is True
        scope = c.get(f"/api/investigations/{iid}/scope").json()
        user = next(s for s in scope if s["kind"] == "user")
        c.patch(f"/api/entities/{user['id']}", json={"scope_status": "compromised"})
        actions = c.post(f"/api/investigations/{iid}/actions/suggest").json()
        assert {a["kind"] for a in actions} >= {"disable_account", "reset_credentials"}
        c.post(f"/api/investigations/{iid}/generate", json={"scope": "new"})
        queue_ = c.get(f"/api/investigations/{iid}/queries").json()
        assert all("priority" in q for q in queue_)
        res = c.post("/api/queries/bulk", json={
            "query_ids": [queue_[0]["id"]], "action": "execute"}).json()
        assert res["results"][0]["ok"]
        q = c.get(f"/api/queries/{queue_[0]['id']}").json()
        ex = q["executions"][0]
        assert ex["completeness"] == "complete" and ex["completeness_note"]
        facets = c.get(f"/api/executions/{ex['id']}/facets").json()
        assert facets["source"] == "stored" and facets["fields"]
        assert "CASE: API" in c.get(f"/api/investigations/{iid}/brief").json()["text"]
        report = c.get(f"/api/investigations/{iid}/export/report.md").text
        assert "## 2. Incident questions" in report and "chain of custody" in report


# ---------------------------------------------------------------- Tier 3

def test_flat_windows_taxonomy_and_artifacts():
    svc = json.dumps({"Channel": "System", "EventID": 7045, "Hostname": "SCRANTON",
                      "ServiceName": "javamtsup",
                      "ImagePath": "C:\\Windows\\System32\\javamtsup.exe",
                      "UtcTime": "2020-05-02 03:10:00.000"})
    e, _ = normalize_raw(svc)
    assert (e.event_type, e.event_action) == ("configuration", "service-installed")
    assert e.service_name == "javamtsup" and "javamtsup" in e.activity
    reg = json.dumps({"Channel": "Microsoft-Windows-Sysmon/Operational",
                      "EventID": 13, "Hostname": "SCRANTON",
                      "Image": "C:\\x\\evil.exe",
                      "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows\\"
                                      "CurrentVersion\\Run\\Updater",
                      "Details": "C:\\x\\evil.exe",
                      "UtcTime": "2020-05-02 03:11:00.000"})
    e, _ = normalize_raw(reg)
    assert e.event_action == "registry-value-set"
    assert e.registry_path.endswith("Run\\Updater") and e.registry_value
    logon = json.dumps({"Channel": "Security", "EventID": "4624", "Hostname": "H",
                        "TargetUserName": "pbeesly", "LogonType": "10",
                        "TargetLogonId": "0x3731F3",
                        "UtcTime": "2020-05-02 03:00:00.000"})
    e, _ = normalize_raw(logon)
    assert e.logon_type == "RemoteInteractive" and e.logon_id == "0x3731f3"


def test_session_and_persistence_intents_translate():
    a = ElasticAdapter()
    win = TimeWindow(gte=T0, lte=T0 + timedelta(hours=1))
    for key, params in [("auth.session_by_logon_id", {"host": "h", "logon_id": "0x1"}),
                        ("persistence.services_on_host", {"host": "h"}),
                        ("persistence.scheduled_tasks_on_host", {"host": "h"}),
                        ("persistence.autorun_registry_on_host", {"host": "h"}),
                        ("persistence.wmi_on_host", {"host": "h"}),
                        ("persistence.accounts_created_on_host", {"host": "h"})]:
        body = a.translate(QueryIntent(intent_key=key, params=params,
                                       time_range=win)).body
        assert body["query"]["bool"]["filter"]
    body = a.translate(QueryIntent(intent_key="persistence.autorun_registry_on_host",
                                   params={"host": "h"}, time_range=win)).body
    pattern = body["query"]["bool"]["should"][0]["wildcard"]["registry.path"]["value"]
    assert "\\\\currentversion\\\\run" in pattern       # escaped for ES


def test_session_template_skips_system_sessions():
    e, _ = normalize_raw(json.dumps({
        "Channel": "Security", "EventID": "4624", "Hostname": "H",
        "TargetUserName": "x", "TargetLogonId": "0x3e7",
        "UtcTime": "2020-05-02 03:00:00.000"}))
    keys = {t.key for t in templates.applicable_templates(e)}
    assert "auth.session_by_logon_id" not in keys


# ---------------------------------------------------------------- Tier 4

def test_ioc_package_separates_victim_ips_and_os_binaries(db):
    inv = engine.create_investigation(db, "c")
    engine.add_pasted_event(db, inv.id, SUSPICIOUS_LOGIN_ECS)   # 45.77.65.211
    internal = json.loads(SUSPICIOUS_LOGIN_ECS)
    internal["source"]["ip"] = "10.0.1.4"
    internal["@timestamp"] = "2020-05-02T02:57:00.000Z"
    engine.add_pasted_event(db, inv.id, json.dumps(internal))
    engine.add_pasted_event(db, inv.id, POWERSHELL_ECS)          # System32 binary
    sections = {t: lines for t, _g, lines in export.ioc_package(db, inv)}
    block = " ".join(sections["Block: external infrastructure"])
    assert "45.77.65.211" in block and "10.0.1.4" not in block
    assert "10.0.1.4" in " ".join(sections["Context — do NOT block: internal addresses"])
    assert not sections["Block / hunt: file hashes"]
    assert sections["Context — do NOT block: operating-system binaries"]


def test_heuristic_external_ip_alone_is_not_high():
    from app.services.ai.provider import EvaluationContext, ResultForAI
    ctx = EvaluationContext(
        query_title="t", query_objective="o", query_reason="r",
        intent_key="network.events_involving_ip", intent_params={"ip": "1.2.3.4"},
        total_hits=1, total_is_exact=True, returned=1,
        results=[ResultForAI(result_id="r1", summary={
            "destination_ip": "13.107.4.50", "host": "h", "timestamp": T0.isoformat()},
            raw_excerpt="")], anchor=T0)
    assert HeuristicProvider().evaluate_results(ctx).relevance == "medium"
