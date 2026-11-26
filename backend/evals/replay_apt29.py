"""
Offline replay evaluation on the APT29 day-1 capture.

Runs the REAL engine, AI provider (heuristic by default), automation pipeline
and Elastic adapter -- only Elasticsearch itself is replaced, by an in-memory
evaluator of the DSL subset the adapter emits (evals/minies.py). Starting from
the attacker's first process (the RTLO .scr on scranton) it plays several
rounds of "automation runs, analyst promotes the recommended evidence", then
scores the investigation:

  * phases reached        -- of the five day-1 attack phases, how many surfaced
                             in any stored result
  * persistence found     -- did a search return the javamtsup service install
  * duplicate pressure    -- queries folded into an existing identical question
  * timeline signal       -- share of promoted events that are attack events
  * seed in host window   -- did "activity on scranton" hold the seed event
                             (fails when truncation keeps the oldest rows)
  * truncated executions  -- searches whose answer did not fit

Usage (from backend/):
    .venv/Scripts/python.exe -m evals.replay_apt29 [--rounds 3] [--budget 40]

Needs infrastructure/elastic/data/apt29_evals_day1_manual.zip (the loader's
pinned download). The transformed corpus is cached in evals/.cache/.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import pickle
import sys
import tempfile
import time
import zipfile
from collections import Counter
from pathlib import Path

BACKEND = Path(__file__).resolve().parent.parent
ROOT = BACKEND.parent
ZIP = ROOT / "infrastructure" / "elastic" / "data" / "apt29_evals_day1_manual.zip"
CACHE = Path(__file__).resolve().parent / ".cache" / "apt29_day1.pkl"

PHASES = ["P1 initial execution (scranton)", "P2 elevation (scranton)",
          "P3 post-exploitation tooling (scranton)",
          "P4 lateral movement + collection (nashua)",
          "P5 persistence execution (scranton reboot)"]


# ---------------------------------------------------------------------------
# ground truth (coarse, from the ATT&CK Evaluations day-1 emulation plan)
# ---------------------------------------------------------------------------

def _g(d, path):
    cur = d
    for p in path.split("."):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return None
    return cur


def _low(x):
    return (x if isinstance(x, str) else str(x or "")).lower()


def phase(d: dict) -> str | None:
    """Phase label of an attack process-start, else None."""
    if _g(d, "event.action") != "process-created" or \
            _g(d, "event.dataset") != "windows.sysmon_operational":
        return None
    h = _low(_g(d, "host.name")).split(".")[0]
    ts = (_g(d, "@timestamp") or "")[11:19]
    name, parent = _low(_g(d, "process.name")), _low(_g(d, "process.parent.name"))
    user = _low(_g(d, "user.name"))
    if h == "scranton" and user == "pbeesly" and "02:55:50" <= ts < "02:58:40" \
            and name != "conhost.exe":
        return PHASES[0]
    if h == "scranton" and user == "pbeesly" and "02:58:40" <= ts < "03:00:00" \
            and name in ("sdclt.exe", "control.exe", "powershell.exe"):
        return PHASES[1]
    if h == "scranton" and user == "pbeesly" and "03:00:00" <= ts < "03:11:00" \
            and name in ("powershell.exe", "sdelete64.exe", "accesschk.exe"):
        return PHASES[2]
    if "03:11:00" <= ts < "03:19:00" and (name == "psexec64.exe" or (
            h == "nashua" and (name in ("psexesvc.exe", "python.exe", "rar.exe",
                                        "sdelete64.exe") or parent == "python.exe"))):
        return PHASES[3]
    if h == "scranton" and "03:19:00" <= ts < "03:23:00" and (
            name in ("javamtsup.exe", "hostui.exe") or parent == "hostui.exe"
            or "hostui" in _low(_g(d, "process.command_line"))):
        return PHASES[4]
    return None


def is_persistence_artefact(d: dict) -> bool:
    """The javamtsup service install (7045 / 4697 / Services registry key)."""
    blob = _low(_g(d, "service.name")) + _low(_g(d, "registry.path")) + \
        _low(json.dumps(_g(d, "winlog.event_data") or {}))
    return "javamtsup" in blob and (
        _g(d, "event.code") in ("7045", "4697") or "services" in blob)


# ---------------------------------------------------------------------------
# corpus
# ---------------------------------------------------------------------------

def load_docs() -> list[tuple[str, dict]]:
    if CACHE.exists():
        with open(CACHE, "rb") as f:
            return pickle.load(f)
    if not ZIP.exists():
        sys.exit(f"Dataset not found: {ZIP}\nRun the Elastic loader's download "
                 f"step first (infrastructure/elastic/scripts).")
    sys.path.insert(0, str(ROOT / "infrastructure" / "elastic" / "scripts"))
    from transform_apt29 import Apt29Transformer
    t = Apt29Transformer("apt29-day1", ZIP.name, include_original=False)
    docs = []
    with zipfile.ZipFile(ZIP) as z, z.open(z.namelist()[0]) as f:
        for line in io.TextIOWrapper(f, encoding="utf-8", errors="replace"):
            r = t.transform_line(line)
            if r:
                did, doc = r
                doc.pop("message", None)
                docs.append((did, doc))
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    with open(CACHE, "wb") as f:
        pickle.dump(docs, f, protocol=4)
    return docs


# ---------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--budget", type=int, default=40,
                    help="automation query budget per round")
    ap.add_argument("--promote", type=int, default=10,
                    help="recommended rows the 'analyst' promotes per evaluation")
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="soc-eval-")
    os.environ["DATABASE_URL"] = f"sqlite:///{Path(tmp).as_posix()}/eval.db"
    os.environ.setdefault("AI_PROVIDER", "heuristic")
    sys.path.insert(0, str(BACKEND))

    from app.config import settings
    from app.db import SessionLocal, init_db
    from app.models import (Evaluation, InvestigationQuery, QueryExecution,
                            QueryResult, TimelineEvent)
    from app.services import automation, connections, engine, query_engine
    from app.services.adapters.elastic import ElasticAdapter
    from evals.minies import MiniES

    t0 = time.time()
    docs = load_docs()
    by_id = dict(docs)
    es = MiniES()
    for did, doc in docs:
        es.add("soc-events-apt29-day1", did, doc)
    es.finalize()
    print(f"corpus: {len(docs):,} docs loaded in {time.time() - t0:.0f}s")

    class ReplayAdapter(ElasticAdapter):
        def _request(self, method, path, body=None):
            return es.search(body or {})

    connections.adapter_for = lambda conn: ReplayAdapter()
    settings.auto_enumerate_pivots = True
    settings.auto_max_queries = args.budget
    settings.auto_max_pivot_depth = 2

    init_db()
    db = SessionLocal()
    connections.seed_from_env(db)
    seed_id, seed_doc = next((d, x) for d, x in docs if phase(x) == PHASES[0]
                             and "scr" in _low(_g(x, "process.name")))
    inv = engine.create_investigation(db, "APT29 replay", "eval")
    seed = engine.add_pasted_event(db, inv.id, json.dumps({
        "_index": "soc-events-apt29-day1", "_id": seed_id, "_source": seed_doc}))
    print(f"seed: {seed.activity}  @ {seed.timestamp}")

    promoted_from: set[str] = set()
    t1 = time.time()
    for rnd in range(1, args.rounds + 1):
        summary = automation.run(db, inv.id, mode="full")
        added = 0
        evals = (db.query(Evaluation).join(QueryExecution)
                 .join(InvestigationQuery)
                 .filter(InvestigationQuery.investigation_id == inv.id).all())
        for ev in evals:
            if ev.id in promoted_from:
                continue
            promoted_from.add(ev.id)
            for item in (ev.recommended_evidence or [])[:args.promote]:
                try:
                    engine.add_result_to_timeline(db, inv.id, item["result_id"])
                    added += 1
                except engine.EngineError:
                    pass
        print(f"round {rnd}: executed={summary['executed']} "
              f"generated={summary['generated']} pivots={summary['pivots_accepted']} "
              f"skipped_dup={summary['skipped_duplicates']} promoted={added} "
              f"stop='{summary['stopped_reason']}'")

    # ---------------------------------------------------------------- score
    queries = db.query(InvestigationQuery).filter(
        InvestigationQuery.investigation_id == inv.id).all()
    executions = [x for q in queries for x in q.executions]
    stored_refs = {r.source_ref.split("/")[-1] for x in executions
                   for r in db.query(QueryResult.source_ref).filter(
                       QueryResult.execution_id == x.id)}
    reached = {phase(by_id[d]) for d in stored_refs if d in by_id} - {None}
    persistence = any(is_persistence_artefact(by_id[d])
                      for d in stored_refs if d in by_id)
    events = db.query(TimelineEvent).filter(
        TimelineEvent.investigation_id == inv.id).all()
    promoted = [e for e in events if e.source_kind == "query_result"]
    attack = [e for e in promoted
              if phase(by_id.get((e.original_event_reference or "").split("/")[-1], {}))]
    host_q = [q for q in queries if q.intent_key == "host.activity_window"
              and q.intent_params.get("host") == "scranton.dmevals.local"]
    seed_in_window = None
    if host_q and host_q[0].executions:
        x = host_q[0].executions[0]
        refs = {r.source_ref for r in x.results}
        seed_in_window = seed.original_event_reference in refs
    folded = sum(q.duplicate_count or 0 for q in queries)
    completeness = Counter(x.completeness for x in executions)

    print("\n=== APT29 replay score ===")
    print(f"phases reached          {len(reached)}/5  "
          f"missing: {sorted(set(PHASES) - reached) or 'none'}")
    print(f"persistence found       {'yes' if persistence else 'NO'} (javamtsup service)")
    print(f"queries                 {len(queries)} created, {len(executions)} executed, "
          f"{folded} duplicate generations folded")
    print(f"timeline                {len(promoted)} promoted, {len(attack)} attack "
          f"events ({100 * len(attack) / max(1, len(promoted)):.0f}% signal)")
    print(f"seed in host window     {seed_in_window}")
    print(f"execution completeness  {dict(completeness)}")
    print(f"replay time             {time.time() - t1:.0f}s")
    db.close()


if __name__ == "__main__":
    main()
