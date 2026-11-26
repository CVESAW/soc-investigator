"""
Automation orchestrator (opt-in).

Chains the deliberately-separate manual steps -- generate, execute, evaluate,
and pivot-enumeration -- into one bounded, resilient pass, so an analyst who
wants a hands-off workflow can enable it instead of clicking each button.

Everything is OFF by default: the tool's default remains manual review, where
the analyst approves/rejects and runs each query. Automation only ever does what
the settings (or an explicit request) enable, and is bounded by hard caps so it
can never run away against the SIEM.

Two entry points:
  * mode="full"       -> generate + execute + evaluate now (enumerate per config).
    Used by the explicit "Auto-investigate" button.
  * mode="configured" -> do only what the auto_* settings enable.
    Used by the run-on-new-event trigger.
"""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from ..config import settings
from ..models import (Evaluation, InvestigationQuery, QueryExecution,
                     SuggestedPivot)
from . import provenance, query_engine, queue
from .engine import EngineError, get_investigation

log = logging.getLogger("soc.automation")


def flags_for(mode: str) -> dict:
    if mode == "full":
        return {"generate": True, "execute": True, "evaluate": True,
                "enumerate": settings.auto_enumerate_pivots}
    # "configured": exactly what the settings enable
    return {"generate": settings.auto_generate,
            "execute": settings.auto_execute,
            "evaluate": settings.auto_evaluate,
            "enumerate": settings.auto_enumerate_pivots}


# Stop once this many executions in a row surface nothing new and relevant:
# the remaining queue is re-observing known evidence.
STALE_LIMIT = 8


def run(db: Session, inv_id: str, *, mode: str = "configured") -> dict:
    with provenance.acting_as("automation"):
        return _run(db, inv_id, mode=mode)


def _run(db: Session, inv_id: str, *, mode: str) -> dict:
    """Best-first: always run the highest-priority ready query next, and stop
    on budget or when results stop being new. Pivots are only accepted while
    budget remains, so automation can never queue more than it can run."""
    get_investigation(db, inv_id)
    flags = flags_for(mode)
    # Pivot enumeration requires results to have been executed and evaluated.
    evaluate = flags["evaluate"] or flags["enumerate"]

    summary = {"generated": 0, "executed": 0, "evaluated": 0,
               "pivots_accepted": 0, "skipped_duplicates": 0, "errors": [],
               "stopped_reason": ""}
    max_queries = settings.auto_max_queries
    state = {"executed": 0, "stale": 0, "stop": ""}

    def _err(what: str, exc: Exception):
        msg = f"{what}: {exc}"
        if len(summary["errors"]) < 10:
            summary["errors"].append(msg)
        log.info("automation %s", msg)

    def next_ready() -> InvestigationQuery | None:
        queue.prioritize(db, inv_id)
        return (db.query(InvestigationQuery)
                .filter(InvestigationQuery.investigation_id == inv_id,
                        InvestigationQuery.status == "ready",
                        ~InvestigationQuery.executions.any())
                .order_by(InvestigationQuery.priority.desc(),
                          InvestigationQuery.created_at)
                .first())

    def run_ready_queries():
        """Execute (and optionally evaluate) ready queries, best first."""
        while not state["stop"]:
            if state["executed"] >= max_queries:
                state["stop"] = f"query budget reached ({max_queries})"
                break
            q = next_ready()
            if q is None:
                break
            try:
                execution = query_engine.execute_query(db, q.id)
                state["executed"] += 1
                summary["executed"] += 1
            except EngineError as exc:
                _err(f"execute '{q.title}'", exc)
                q.status = "failed"
                db.commit()
                continue
            if execution.status == "complete" and evaluate:
                try:
                    query_engine.evaluate_execution(db, execution.id)
                    summary["evaluated"] += 1
                except EngineError as exc:
                    _err(f"evaluate '{q.title}'", exc)
                # A complete 0-hit search answers its question (a real
                # negative), so only searches that returned rows but nothing
                # new count towards diminishing returns.
                if execution.total_hits:
                    new = sum(1 for r in execution.results
                              if r.verdict == "relevant_new")
                    state["stale"] = 0 if new else state["stale"] + 1
                if state["stale"] >= STALE_LIMIT:
                    state["stop"] = (f"diminishing returns: last {STALE_LIMIT} "
                                     f"queries found nothing new")

    if flags["generate"]:
        try:
            summary["generated"] += len(query_engine.generate_queries(db, inv_id, "new"))
        except EngineError as exc:
            _err("generate", exc)

    if flags["execute"]:
        run_ready_queries()

    if flags["enumerate"] and flags["execute"]:
        for _ in range(settings.auto_max_pivot_depth):
            if state["stop"]:
                break
            budget = max_queries - state["executed"]
            if budget <= 0:
                state["stop"] = f"query budget reached ({max_queries})"
                break
            pivots = _suggested_pivots(db, inv_id)
            if not pivots:
                break
            for pv in pivots:
                if budget <= 0:
                    break
                try:
                    before = pv.accepted_query_id
                    q = query_engine.accept_pivot(db, pv.id)
                    if q.source_pivot_id == pv.id and not before:
                        summary["pivots_accepted"] += 1
                        budget -= 1
                    else:
                        summary["skipped_duplicates"] += 1
                except EngineError as exc:
                    _err("accept pivot", exc)
            # newly-added events from promoted results may open fresh angles
            if flags["generate"]:
                try:
                    summary["generated"] += len(
                        query_engine.generate_queries(db, inv_id, "new"))
                except EngineError as exc:
                    _err("generate", exc)
            run_ready_queries()

    summary["capped"] = state["executed"] >= max_queries
    summary["stopped_reason"] = state["stop"] or (
        "nothing left to run" if flags["execute"] else "generation only")
    return summary


def _suggested_pivots(db: Session, inv_id: str) -> list[SuggestedPivot]:
    return (db.query(SuggestedPivot)
            .join(Evaluation, Evaluation.id == SuggestedPivot.evaluation_id)
            .join(QueryExecution, QueryExecution.id == Evaluation.execution_id)
            .join(InvestigationQuery,
                  InvestigationQuery.id == QueryExecution.query_id)
            .filter(InvestigationQuery.investigation_id == inv_id,
                    SuggestedPivot.status == "suggested")
            .order_by(InvestigationQuery.priority.desc())
            .all())
